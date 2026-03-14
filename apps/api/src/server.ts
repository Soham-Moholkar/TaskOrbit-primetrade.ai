import path from "node:path";
import crypto from "node:crypto";

import { hash, verify } from "@node-rs/argon2";
import { Prisma, PrismaClient, Role, TaskStatus } from "@prisma/client";
import cookieParser from "cookie-parser";
import cors from "cors";
import dotenv from "dotenv";
import express, { type NextFunction, type Request, type Response } from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import jwt, { type JwtPayload } from "jsonwebtoken";
import swaggerUi from "swagger-ui-express";
import { ZodError, z } from "zod";

dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_PORT: z.string().default("4000"),
  FRONTEND_URL: z.string().default("http://localhost:5173"),
  DATABASE_URL: z.string().min(1),
  JWT_SECRET: z.string().min(32),
  JWT_EXPIRES_IN: z.string().default("4h"),
  COOKIE_SECURE: z.string().default("false"),
  COOKIE_SAME_SITE: z.enum(["lax", "strict", "none"]).default("lax"),
  TRUST_PROXY_HOPS: z.string().default("0"),
});

function parseBoolean(value: string) {
  return value.trim().toLowerCase() === "true";
}

function parseDuration(value: string) {
  const match = value.trim().match(/^(\d+)(ms|s|m|h|d)$/i);

  if (!match) {
    throw new Error(`Unsupported JWT_EXPIRES_IN value: ${value}`);
  }

  const amount = Number(match[1]!);
  const unit = match[2]!.toLowerCase();
  const multipliers: Record<string, number> = {
    ms: 1,
    s: 1000,
    m: 60_000,
    h: 3_600_000,
    d: 86_400_000,
  };

  return amount * multipliers[unit]!;
}

const rawEnv = envSchema.parse(process.env);

if (rawEnv.NODE_ENV === "production" && rawEnv.JWT_SECRET.startsWith("replace_")) {
  throw new Error("Replace JWT_SECRET before running in production.");
}

const env = {
  port: Number(rawEnv.API_PORT),
  jwtSecret: rawEnv.JWT_SECRET,
  jwtExpiresIn: rawEnv.JWT_EXPIRES_IN,
  jwtMaxAgeMs: parseDuration(rawEnv.JWT_EXPIRES_IN),
  cookieSecure: parseBoolean(rawEnv.COOKIE_SECURE),
  cookieSameSite: rawEnv.COOKIE_SAME_SITE as "lax" | "strict" | "none",
  trustProxyHops: Number(rawEnv.TRUST_PROXY_HOPS),
  allowedOrigins: rawEnv.FRONTEND_URL.split(",").map((item) => item.trim()).filter(Boolean),
};

type SessionUser = {
  id: string;
  name: string;
  email: string;
  role: Role;
};

type AuthedRequest = Request & {
  auth?: SessionUser;
};

class AppError extends Error {
  constructor(
    public statusCode: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

const prisma = new PrismaClient({
  log: ["warn", "error"],
});

const authCookieName = "rond_session";
const csrfCookieName = "rond_csrf";
const csrfHeaderName = "x-csrf-token";

const registerSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(255).transform((value) => value.toLowerCase()),
  password: z
    .string()
    .min(10, "Password must be at least 10 characters.")
    .max(72)
    .regex(/[A-Z]/, "Password must include an uppercase letter.")
    .regex(/[a-z]/, "Password must include a lowercase letter.")
    .regex(/\d/, "Password must include a number."),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(255).transform((value) => value.toLowerCase()),
  password: z.string().min(1).max(128),
});

const taskIdSchema = z.object({
  id: z.string().uuid(),
});

const taskBodySchema = z.object({
  title: z.string().trim().min(1).max(120),
  description: z.string().trim().max(500).optional().transform((value) => value || undefined),
  status: z.nativeEnum(TaskStatus).default(TaskStatus.TODO),
  dueDate: z.string().datetime().nullable().optional(),
});

const updateTaskSchema = z
  .object({
    title: z.string().trim().min(1).max(120).optional(),
    description: z.string().trim().max(500).nullable().optional(),
    status: z.nativeEnum(TaskStatus).optional(),
    dueDate: z.string().datetime().nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, "Provide at least one field to update.");

const taskQuerySchema = z.object({
  scope: z.enum(["mine", "all"]).optional().default("mine"),
  status: z.nativeEnum(TaskStatus).optional(),
});

const roleBodySchema = z.object({
  role: z.nativeEnum(Role),
});

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
});

const app = express();

if (env.trustProxyHops > 0) {
  app.set("trust proxy", env.trustProxyHops);
}

app.disable("x-powered-by");
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: false,
  }),
);
app.use(
  cors({
    credentials: true,
    origin(origin, callback) {
      if (!origin || env.allowedOrigins.includes(origin)) {
        callback(null, true);
        return;
      }

      callback(new AppError(403, "CORS_ORIGIN_DENIED", "Origin not allowed by CORS."));
    },
    allowedHeaders: ["Content-Type", csrfHeaderName],
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  }),
);
app.use(express.json({ limit: "100kb" }));
app.use(express.urlencoded({ extended: false, limit: "25kb", parameterLimit: 20 }));
app.use(cookieParser());
app.use(
  "/api",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
  }),
);

const publicUserSelect = {
  id: true,
  name: true,
  email: true,
  role: true,
  createdAt: true,
  updatedAt: true,
} as const;

const taskSelect = {
  id: true,
  title: true,
  description: true,
  status: true,
  dueDate: true,
  ownerId: true,
  createdAt: true,
  updatedAt: true,
  owner: {
    select: {
      id: true,
      name: true,
      email: true,
    },
  },
} as const;

const authCookieOptions = {
  httpOnly: true,
  sameSite: env.cookieSameSite,
  secure: env.cookieSecure,
  path: "/",
  maxAge: env.jwtMaxAgeMs,
} as const;

const csrfCookieOptions = {
  httpOnly: false,
  sameSite: env.cookieSameSite,
  secure: env.cookieSecure,
  path: "/",
  maxAge: env.jwtMaxAgeMs,
} as const;

const openApiDocument = {
  openapi: "3.0.3",
  info: {
    title: "Rond Tasks API",
    version: "1.0.0",
  },
  servers: [{ url: `http://localhost:${env.port}/api/v1` }],
  paths: {
    "/health": { get: { summary: "Health check" } },
    "/auth/csrf-token": { get: { summary: "Get CSRF token" } },
    "/auth/register": { post: { summary: "Register" } },
    "/auth/login": { post: { summary: "Login" } },
    "/auth/logout": { post: { summary: "Logout" } },
    "/auth/me": { get: { summary: "Current user" } },
    "/tasks": { get: { summary: "List tasks" }, post: { summary: "Create task" } },
    "/tasks/{id}": {
      get: { summary: "Get task" },
      patch: { summary: "Update task" },
      delete: { summary: "Delete task" },
    },
    "/users": { get: { summary: "List users (admin)" } },
    "/users/{id}/role": { patch: { summary: "Update user role (admin)" } },
  },
};

function wrap(
  handler: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void>,
) {
  return (req: Request, res: Response, next: NextFunction) => {
    void handler(req as AuthedRequest, res, next).catch(next);
  };
}

async function hashPassword(password: string) {
  return hash(password, {
    memoryCost: 19_456,
    outputLen: 32,
    parallelism: 1,
    timeCost: 2,
  });
}

async function verifyPassword(passwordHash: string, password: string) {
  return verify(passwordHash, password);
}

function signSession(user: SessionUser) {
  const options: jwt.SignOptions = {
    expiresIn: env.jwtExpiresIn as jwt.SignOptions["expiresIn"],
    subject: user.id,
  };

  return jwt.sign(
    {
      email: user.email,
      name: user.name,
      role: user.role,
    },
    env.jwtSecret,
    options,
  );
}

function readSession(token: string) {
  const decoded = jwt.verify(token, env.jwtSecret) as JwtPayload;

  if (!decoded.sub || typeof decoded.name !== "string" || typeof decoded.email !== "string") {
    throw new AppError(401, "INVALID_SESSION", "Session is invalid.");
  }

  if (decoded.role !== "USER" && decoded.role !== "ADMIN") {
    throw new AppError(401, "INVALID_SESSION", "Session is invalid.");
  }

  return {
    id: decoded.sub,
    name: decoded.name,
    email: decoded.email,
    role: decoded.role,
  } satisfies SessionUser;
}

function issueCsrfToken(res: Response) {
  const csrfToken = crypto.randomBytes(32).toString("hex");
  res.cookie(csrfCookieName, csrfToken, csrfCookieOptions);
  return csrfToken;
}

function requireCsrf(req: Request) {
  const cookieToken = req.cookies[csrfCookieName];
  const headerToken = req.header(csrfHeaderName);

  if (!cookieToken || !headerToken || cookieToken !== headerToken) {
    throw new AppError(403, "CSRF_TOKEN_INVALID", "CSRF validation failed.");
  }

  const origin = req.header("origin");

  if (origin && !env.allowedOrigins.includes(origin)) {
    throw new AppError(403, "ORIGIN_NOT_ALLOWED", "Requests from this origin are not allowed.");
  }
}

function requireAuth(req: AuthedRequest) {
  const token = req.cookies[authCookieName];

  if (!token) {
    throw new AppError(401, "UNAUTHENTICATED", "Authentication is required.");
  }

  const auth = readSession(token);
  req.auth = auth;
  return auth;
}

function requireAdmin(req: AuthedRequest) {
  const auth = requireAuth(req);

  if (auth.role !== "ADMIN") {
    throw new AppError(403, "FORBIDDEN", "Admin access is required.");
  }

  return auth;
}

function ensureTaskAccess(taskOwnerId: string, auth: SessionUser) {
  if (auth.role !== "ADMIN" && taskOwnerId !== auth.id) {
    throw new AppError(403, "TASK_ACCESS_DENIED", "You do not have access to this task.");
  }
}

function normalizeTaskPayload(input: {
  title?: string;
  description?: string | null;
  status?: TaskStatus;
  dueDate?: string | null;
}) {
  return {
    ...(input.title !== undefined ? { title: input.title } : {}),
    ...(input.description !== undefined ? { description: input.description || null } : {}),
    ...(input.status !== undefined ? { status: input.status } : {}),
    ...(input.dueDate !== undefined ? { dueDate: input.dueDate ? new Date(input.dueDate) : null } : {}),
  };
}

app.get("/openapi.json", (_req, res) => {
  res.json(openApiDocument);
});

app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(openApiDocument));

app.get(
  "/api/v1/health",
  wrap(async (_req, res) => {
    res.json({
      success: true,
      data: {
        service: "rond-tasks-api",
        status: "ok",
        version: "v1",
      },
    });
  }),
);

app.get(
  "/api/v1/auth/csrf-token",
  wrap(async (_req, res) => {
    res.json({
      success: true,
      data: {
        csrfToken: issueCsrfToken(res),
      },
    });
  }),
);

app.post(
  "/api/v1/auth/register",
  authRateLimit,
  wrap(async (req, res) => {
    requireCsrf(req);
    const body = registerSchema.parse(req.body);

    const existingUser = await prisma.user.findUnique({
      where: { email: body.email },
      select: { id: true },
    });

    if (existingUser) {
      throw new AppError(409, "EMAIL_IN_USE", "An account with this email already exists.");
    }

    const user = await prisma.user.create({
      data: {
        name: body.name,
        email: body.email,
        passwordHash: await hashPassword(body.password),
      },
      select: publicUserSelect,
    });

    const sessionUser: SessionUser = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
    };

    res.cookie(authCookieName, signSession(sessionUser), authCookieOptions);
    res.status(201).json({
      success: true,
      message: "Registration successful.",
      data: {
        user,
        csrfToken: issueCsrfToken(res),
      },
    });
  }),
);

app.post(
  "/api/v1/auth/login",
  authRateLimit,
  wrap(async (req, res) => {
    requireCsrf(req);
    const body = loginSchema.parse(req.body);

    const user = await prisma.user.findUnique({
      where: { email: body.email },
      select: {
        id: true,
        name: true,
        email: true,
        role: true,
        passwordHash: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    if (!user || !(await verifyPassword(user.passwordHash, body.password))) {
      throw new AppError(401, "INVALID_CREDENTIALS", "Invalid email or password.");
    }

    res.cookie(
      authCookieName,
      signSession({
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
      }),
      authCookieOptions,
    );

    res.json({
      success: true,
      message: "Login successful.",
      data: {
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          createdAt: user.createdAt,
          updatedAt: user.updatedAt,
        },
        csrfToken: issueCsrfToken(res),
      },
    });
  }),
);

app.post(
  "/api/v1/auth/logout",
  wrap(async (req, res) => {
    requireAuth(req);
    requireCsrf(req);
    res.cookie(authCookieName, "", {
      ...authCookieOptions,
      expires: new Date(0),
    });
    res.json({
      success: true,
      message: "Logout successful.",
      data: {
        csrfToken: issueCsrfToken(res),
      },
    });
  }),
);

app.get(
  "/api/v1/auth/me",
  wrap(async (req, res) => {
    const auth = requireAuth(req);

    const user = await prisma.user.findUnique({
      where: { id: auth.id },
      select: publicUserSelect,
    });

    if (!user) {
      throw new AppError(404, "USER_NOT_FOUND", "User not found.");
    }

    res.json({
      success: true,
      data: {
        user,
      },
    });
  }),
);

app.get(
  "/api/v1/tasks",
  wrap(async (req, res) => {
    const auth = requireAuth(req);
    const query = taskQuerySchema.parse(req.query);

    const where: Prisma.TaskWhereInput = {};

    if (query.status) {
      where.status = query.status;
    }

    if (auth.role !== "ADMIN" || query.scope !== "all") {
      where.ownerId = auth.id;
    }

    const tasks = await prisma.task.findMany({
      where,
      select: taskSelect,
      orderBy: [{ updatedAt: "desc" }],
    });

    res.json({
      success: true,
      data: {
        tasks,
      },
    });
  }),
);

app.post(
  "/api/v1/tasks",
  wrap(async (req, res) => {
    const auth = requireAuth(req);
    requireCsrf(req);
    const body = taskBodySchema.parse(req.body);

    const task = await prisma.task.create({
      data: {
        ...normalizeTaskPayload(body),
        title: body.title,
        ownerId: auth.id,
      },
      select: taskSelect,
    });

    res.status(201).json({
      success: true,
      message: "Task created successfully.",
      data: {
        task,
      },
    });
  }),
);

app.get(
  "/api/v1/tasks/:id",
  wrap(async (req, res) => {
    const auth = requireAuth(req);
    const params = taskIdSchema.parse(req.params);

    const task = await prisma.task.findUnique({
      where: { id: params.id },
      select: taskSelect,
    });

    if (!task) {
      throw new AppError(404, "TASK_NOT_FOUND", "Task not found.");
    }

    ensureTaskAccess(task.ownerId, auth);

    res.json({
      success: true,
      data: {
        task,
      },
    });
  }),
);

app.patch(
  "/api/v1/tasks/:id",
  wrap(async (req, res) => {
    const auth = requireAuth(req);
    requireCsrf(req);
    const params = taskIdSchema.parse(req.params);
    const body = updateTaskSchema.parse(req.body);

    const existingTask = await prisma.task.findUnique({
      where: { id: params.id },
      select: { id: true, ownerId: true },
    });

    if (!existingTask) {
      throw new AppError(404, "TASK_NOT_FOUND", "Task not found.");
    }

    ensureTaskAccess(existingTask.ownerId, auth);

    const task = await prisma.task.update({
      where: { id: params.id },
      data: normalizeTaskPayload(body),
      select: taskSelect,
    });

    res.json({
      success: true,
      message: "Task updated successfully.",
      data: {
        task,
      },
    });
  }),
);

app.delete(
  "/api/v1/tasks/:id",
  wrap(async (req, res) => {
    const auth = requireAuth(req);
    requireCsrf(req);
    const params = taskIdSchema.parse(req.params);

    const existingTask = await prisma.task.findUnique({
      where: { id: params.id },
      select: { id: true, ownerId: true },
    });

    if (!existingTask) {
      throw new AppError(404, "TASK_NOT_FOUND", "Task not found.");
    }

    ensureTaskAccess(existingTask.ownerId, auth);

    await prisma.task.delete({
      where: { id: params.id },
    });

    res.json({
      success: true,
      message: "Task deleted successfully.",
    });
  }),
);

app.get(
  "/api/v1/users",
  wrap(async (req, res) => {
    requireAdmin(req);

    const users = await prisma.user.findMany({
      select: {
        id: true,
        name: true,
        email: true,
        role: true,
        createdAt: true,
        updatedAt: true,
        _count: {
          select: {
            tasks: true,
          },
        },
      },
      orderBy: [{ createdAt: "asc" }],
    });

    res.json({
      success: true,
      data: {
        users,
      },
    });
  }),
);

app.patch(
  "/api/v1/users/:id/role",
  wrap(async (req, res) => {
    const auth = requireAdmin(req);
    requireCsrf(req);
    const params = taskIdSchema.parse(req.params);
    const body = roleBodySchema.parse(req.body);

    if (auth.id === params.id && body.role === Role.USER) {
      throw new AppError(400, "SELF_ROLE_CHANGE_BLOCKED", "Use another admin account to demote this user.");
    }

    const user = await prisma.user.update({
      where: { id: params.id },
      data: { role: body.role },
      select: publicUserSelect,
    });

    res.json({
      success: true,
      message: "User role updated successfully.",
      data: {
        user,
      },
    });
  }),
);

app.use((req, _res, next) => {
  next(new AppError(404, "NOT_FOUND", `Route ${req.method} ${req.originalUrl} was not found.`));
});

app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (error instanceof ZodError) {
    res.status(400).json({
      success: false,
      error: {
        code: "VALIDATION_FAILED",
        message: "Request validation failed.",
        details: error.issues.map((issue) => ({
          field: issue.path.join("."),
          message: issue.message,
        })),
      },
    });
    return;
  }

  if (error instanceof Prisma.PrismaClientKnownRequestError) {
    if (error.code === "P2002") {
      res.status(409).json({
        success: false,
        error: {
          code: "CONFLICT",
          message: "That record already exists.",
        },
      });
      return;
    }

    if (error.code === "P2025") {
      res.status(404).json({
        success: false,
        error: {
          code: "NOT_FOUND",
          message: "The requested record was not found.",
        },
      });
      return;
    }
  }

  if (error instanceof AppError) {
    res.status(error.statusCode).json({
      success: false,
      error: {
        code: error.code,
        message: error.message,
        details: error.details,
      },
    });
    return;
  }

  console.error(error);
  res.status(500).json({
    success: false,
    error: {
      code: "INTERNAL_SERVER_ERROR",
      message: "Something went wrong on the server.",
    },
  });
});

app.listen(env.port, () => {
  console.log(`API listening on http://localhost:${env.port}`);
});
