import { useEffect, useState, type FormEvent } from "react";

type Role = "USER" | "ADMIN";
type TaskStatus = "TODO" | "IN_PROGRESS" | "DONE";
type AuthMode = "login" | "register";
type Notice = { type: "error" | "success"; text: string } | null;

interface User {
  id: string;
  name: string;
  email: string;
  role: Role;
  createdAt: string;
  updatedAt: string;
}

interface UserSummary extends User {
  _count: {
    tasks: number;
  };
}

interface Task {
  id: string;
  title: string;
  description: string | null;
  status: TaskStatus;
  dueDate: string | null;
  ownerId: string;
  owner: {
    id: string;
    name: string;
    email: string;
  };
  createdAt: string;
  updatedAt: string;
}

interface ApiErrorPayload {
  code: string;
  message: string;
  details?: unknown;
}

interface ApiSuccess<T> {
  success: true;
  message?: string;
  data: T;
}

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:4000/api/v1";
const CSRF_HEADER_NAME = "X-CSRF-Token";

const emptyTaskForm = {
  title: "",
  description: "",
  status: "TODO" as TaskStatus,
  dueDate: "",
};

class ApiClientError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

function setCsrfToken(nextToken: string | null) {
  csrfToken = nextToken;
}

async function parseJson<T>(response: Response): Promise<T | null> {
  try {
    return (await response.json()) as T;
  } catch {
    return null;
  }
}

async function request<T>(path: string, init: RequestInit = {}) {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);

  headers.set("Accept", "application/json");

  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    if (!csrfToken) {
      await refreshCsrfToken();
    }

    if (csrfToken) {
      headers.set(CSRF_HEADER_NAME, csrfToken);
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    credentials: "include",
    headers,
  });

  const payload = await parseJson<ApiSuccess<T> | { error?: ApiErrorPayload }>(response);

  if (!response.ok) {
    throw new ApiClientError(
      payload && "error" in payload && payload.error?.message
        ? payload.error.message
        : `Request failed with status ${response.status}.`,
      response.status,
      payload && "error" in payload ? payload.error?.code : undefined,
      payload && "error" in payload ? payload.error?.details : undefined,
    );
  }

  if (payload && "data" in payload && typeof payload.data === "object" && payload.data !== null && "csrfToken" in payload.data) {
    setCsrfToken((payload.data as { csrfToken?: string }).csrfToken ?? null);
  }

  return payload as ApiSuccess<T>;
}

async function refreshCsrfToken() {
  const payload = await request<{ csrfToken: string }>("/auth/csrf-token");
  setCsrfToken(payload.data.csrfToken);
}

async function registerUser(input: { name: string; email: string; password: string }) {
  const payload = await request<{ user: User; csrfToken: string }>("/auth/register", {
    method: "POST",
    body: JSON.stringify(input),
  });

  return payload.data.user;
}

async function loginUser(input: { email: string; password: string }) {
  const payload = await request<{ user: User; csrfToken: string }>("/auth/login", {
    method: "POST",
    body: JSON.stringify(input),
  });

  return payload.data.user;
}

async function logoutUser() {
  await request<{ csrfToken: string }>("/auth/logout", {
    method: "POST",
  });
}

async function getCurrentUser() {
  const payload = await request<{ user: User }>("/auth/me");
  return payload.data.user;
}

async function listTasks(filters: { scope: "mine" | "all"; status: "ALL" | TaskStatus }) {
  const search = new URLSearchParams();

  search.set("scope", filters.scope);

  if (filters.status !== "ALL") {
    search.set("status", filters.status);
  }

  const payload = await request<{ tasks: Task[] }>(`/tasks?${search.toString()}`);
  return payload.data.tasks;
}

async function createTask(input: { title: string; description?: string; status: TaskStatus; dueDate?: string | null }) {
  const payload = await request<{ task: Task }>("/tasks", {
    method: "POST",
    body: JSON.stringify(input),
  });

  return payload.data.task;
}

async function updateTask(
  taskId: string,
  input: { title?: string; description?: string | null; status?: TaskStatus; dueDate?: string | null },
) {
  const payload = await request<{ task: Task }>(`/tasks/${taskId}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });

  return payload.data.task;
}

async function deleteTask(taskId: string) {
  await request(`/tasks/${taskId}`, {
    method: "DELETE",
  });
}

async function listUsers() {
  const payload = await request<{ users: UserSummary[] }>("/users");
  return payload.data.users;
}

async function updateUserRole(userId: string, role: Role) {
  const payload = await request<{ user: User }>(`/users/${userId}/role`, {
    method: "PATCH",
    body: JSON.stringify({ role }),
  });

  return payload.data.user;
}

function formatErrorMessage(error: unknown) {
  if (error instanceof ApiClientError) {
    return error.message;
  }

  if (error instanceof Error) {
    return error.message;
  }

  return "Something went wrong.";
}

function toLocalDateInput(value: string | null) {
  if (!value) {
    return "";
  }

  const date = new Date(value);
  const localTime = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return localTime.toISOString().slice(0, 16);
}

function formatDate(value: string | null) {
  if (!value) {
    return "No deadline";
  }

  return new Date(value).toLocaleString();
}

function taskPayloadFromForm(form: typeof emptyTaskForm) {
  return {
    title: form.title.trim(),
    description: form.description.trim() || undefined,
    status: form.status,
    dueDate: form.dueDate ? new Date(form.dueDate).toISOString() : null,
  };
}

export default function App() {
  const [authMode, setAuthMode] = useState<AuthMode>("login");
  const [sessionLoading, setSessionLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [filters, setFilters] = useState<{ scope: "mine" | "all"; status: "ALL" | TaskStatus }>({
    scope: "mine",
    status: "ALL",
  });
  const [loginForm, setLoginForm] = useState({ email: "", password: "" });
  const [registerForm, setRegisterForm] = useState({ name: "", email: "", password: "" });
  const [taskForm, setTaskForm] = useState(emptyTaskForm);
  const [editingTaskId, setEditingTaskId] = useState<string | null>(null);
  const [roleDrafts, setRoleDrafts] = useState<Record<string, Role>>({});

  useEffect(() => {
    let active = true;

    async function initialize() {
      setSessionLoading(true);

      try {
        await refreshCsrfToken();
        const user = await getCurrentUser();

        if (active) {
          setCurrentUser(user);
          setNotice(null);
        }
      } catch (error) {
        if (active) {
          setCurrentUser(null);

          if (!(error instanceof ApiClientError) || error.status !== 401) {
            setNotice({ type: "error", text: formatErrorMessage(error) });
          }
        }
      } finally {
        if (active) {
          setSessionLoading(false);
        }
      }
    }

    void initialize();

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!currentUser) {
      setTasks([]);
      setUsers([]);
      return;
    }

    const user = currentUser;
    let active = true;

    async function loadTasks() {
      try {
        const scope = user.role === "ADMIN" ? filters.scope : "mine";
        const nextTasks = await listTasks({ scope, status: filters.status });

        if (active) {
          setTasks(nextTasks);
        }
      } catch (error) {
        if (active) {
          setNotice({ type: "error", text: formatErrorMessage(error) });
        }
      }
    }

    void loadTasks();

    return () => {
      active = false;
    };
  }, [currentUser, filters.scope, filters.status]);

  useEffect(() => {
    if (currentUser?.role !== "ADMIN") {
      setUsers([]);
      return;
    }

    let active = true;

    async function loadUsers() {
      try {
        const nextUsers = await listUsers();

        if (active) {
          setUsers(nextUsers);
          setRoleDrafts(
            nextUsers.reduce<Record<string, Role>>((accumulator, user) => {
              accumulator[user.id] = user.role;
              return accumulator;
            }, {}),
          );
        }
      } catch (error) {
        if (active) {
          setNotice({ type: "error", text: formatErrorMessage(error) });
        }
      }
    }

    void loadUsers();

    return () => {
      active = false;
    };
  }, [currentUser]);

  async function reloadTasks() {
    const scope = currentUser?.role === "ADMIN" ? filters.scope : "mine";
    const nextTasks = await listTasks({ scope: scope ?? "mine", status: filters.status });
    setTasks(nextTasks);
  }

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);

    try {
      const user = await loginUser(loginForm);
      setCurrentUser(user);
      setLoginForm({ email: "", password: "" });
      setNotice({ type: "success", text: "Logged in." });
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);

    try {
      const user = await registerUser(registerForm);
      setCurrentUser(user);
      setRegisterForm({ name: "", email: "", password: "" });
      setNotice({ type: "success", text: "Registered and logged in." });
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);

    try {
      await logoutUser();
      setCurrentUser(null);
      setTasks([]);
      setUsers([]);
      setEditingTaskId(null);
      setTaskForm(emptyTaskForm);
      setNotice({ type: "success", text: "Logged out." });
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  async function handleTaskSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);

    try {
      if (editingTaskId) {
        await updateTask(editingTaskId, taskPayloadFromForm(taskForm));
        setNotice({ type: "success", text: "Task updated." });
      } else {
        await createTask(taskPayloadFromForm(taskForm));
        setNotice({ type: "success", text: "Task created." });
      }

      await reloadTasks();
      setTaskForm(emptyTaskForm);
      setEditingTaskId(null);
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteTask(taskId: string) {
    if (!window.confirm("Delete this task?")) {
      return;
    }

    setBusy(true);

    try {
      await deleteTask(taskId);
      await reloadTasks();
      setNotice({ type: "success", text: "Task deleted." });
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  async function handleRoleUpdate(userId: string) {
    const nextRole = roleDrafts[userId];

    if (!nextRole) {
      return;
    }

    setBusy(true);

    try {
      await updateUserRole(userId, nextRole);
      const nextUsers = await listUsers();
      setUsers(nextUsers);
      setNotice({ type: "success", text: "Role updated." });
    } catch (error) {
      setNotice({ type: "error", text: formatErrorMessage(error) });
    } finally {
      setBusy(false);
    }
  }

  function startEdit(task: Task) {
    setEditingTaskId(task.id);
    setTaskForm({
      title: task.title,
      description: task.description ?? "",
      status: task.status,
      dueDate: toLocalDateInput(task.dueDate),
    });
  }

  return (
    <main className="workspace">
      <header className="workspace-header">
        <div>
          <p className="eyebrow">Coding Test</p>
          <h2>Task API Tester</h2>
        </div>
        <a className="ghost-link" href="http://localhost:4000/api-docs" target="_blank" rel="noreferrer">
          Swagger
        </a>
      </header>

      <p className="hint">Small React page for testing the auth and task endpoints.</p>

      {notice ? <div className={`notice notice-${notice.type}`}>{notice.text}</div> : null}

      {sessionLoading ? (
        <section className="card loader-card">
          <p>Loading session...</p>
        </section>
      ) : currentUser ? (
        <>
          <section className="card session-card">
            <div>
              <p className="eyebrow">Logged In</p>
              <h3>{currentUser.name}</h3>
              <p>
                {currentUser.email} | {currentUser.role}
              </p>
            </div>
            <button className="secondary-button" disabled={busy} onClick={handleLogout} type="button">
              Logout
            </button>
          </section>

          <section className="card filter-card">
            <div className="filter-group">
              <label>
                Scope
                <select
                  disabled={busy || currentUser.role !== "ADMIN"}
                  value={currentUser.role === "ADMIN" ? filters.scope : "mine"}
                  onChange={(event) =>
                    setFilters((previous) => ({
                      ...previous,
                      scope: event.target.value as "mine" | "all",
                    }))
                  }
                >
                  <option value="mine">My tasks</option>
                  <option value="all">All tasks</option>
                </select>
              </label>
              <label>
                Status
                <select
                  disabled={busy}
                  value={filters.status}
                  onChange={(event) =>
                    setFilters((previous) => ({
                      ...previous,
                      status: event.target.value as "ALL" | TaskStatus,
                    }))
                  }
                >
                  <option value="ALL">All</option>
                  <option value="TODO">Todo</option>
                  <option value="IN_PROGRESS">In progress</option>
                  <option value="DONE">Done</option>
                </select>
              </label>
            </div>
          </section>

          <section className="content-grid">
            <section className="card">
              <div className="card-heading">
                <div>
                  <p className="eyebrow">Task Form</p>
                  <h3>{editingTaskId ? "Edit task" : "Create task"}</h3>
                </div>
                {editingTaskId ? (
                  <button
                    className="ghost-button"
                    disabled={busy}
                    type="button"
                    onClick={() => {
                      setEditingTaskId(null);
                      setTaskForm(emptyTaskForm);
                    }}
                  >
                    Cancel
                  </button>
                ) : null}
              </div>

              <form className="stacked-form" onSubmit={handleTaskSubmit}>
                <label>
                  Title
                  <input
                    required
                    maxLength={120}
                    value={taskForm.title}
                    onChange={(event) => setTaskForm((previous) => ({ ...previous, title: event.target.value }))}
                  />
                </label>
                <label>
                  Description
                  <textarea
                    maxLength={500}
                    rows={4}
                    value={taskForm.description}
                    onChange={(event) => setTaskForm((previous) => ({ ...previous, description: event.target.value }))}
                  />
                </label>
                <div className="inline-fields">
                  <label>
                    Status
                    <select
                      value={taskForm.status}
                      onChange={(event) =>
                        setTaskForm((previous) => ({ ...previous, status: event.target.value as TaskStatus }))
                      }
                    >
                      <option value="TODO">Todo</option>
                      <option value="IN_PROGRESS">In progress</option>
                      <option value="DONE">Done</option>
                    </select>
                  </label>
                  <label>
                    Due date
                    <input
                      type="datetime-local"
                      value={taskForm.dueDate}
                      onChange={(event) => setTaskForm((previous) => ({ ...previous, dueDate: event.target.value }))}
                    />
                  </label>
                </div>
                <button className="primary-button" disabled={busy} type="submit">
                  {editingTaskId ? "Save" : "Create"}
                </button>
              </form>
            </section>

            <section className="card">
              <div className="card-heading">
                <div>
                  <p className="eyebrow">Tasks</p>
                  <h3>Task list</h3>
                </div>
                <span className="pill">{tasks.length}</span>
              </div>

              <div className="task-list">
                {tasks.length === 0 ? (
                  <div className="empty-state">
                    <p>No tasks found.</p>
                  </div>
                ) : (
                  tasks.map((task) => (
                    <article className="task-card" key={task.id}>
                      <div className="task-topline">
                        <span className={`status-chip status-${task.status.toLowerCase()}`}>{task.status}</span>
                        <span className="task-date">{formatDate(task.dueDate)}</span>
                      </div>
                      <h4>{task.title}</h4>
                      <p>{task.description || "No description."}</p>
                      <div className="task-meta">
                        <span>Owner: {task.owner.name}</span>
                        <span>Updated: {formatDate(task.updatedAt)}</span>
                      </div>
                      <div className="task-actions">
                        <button className="ghost-button" type="button" disabled={busy} onClick={() => startEdit(task)}>
                          Edit
                        </button>
                        <button
                          className="ghost-button danger-button"
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDeleteTask(task.id)}
                        >
                          Delete
                        </button>
                      </div>
                    </article>
                  ))
                )}
              </div>
            </section>
          </section>

          {currentUser.role === "ADMIN" ? (
            <section className="card">
              <div className="card-heading">
                <div>
                  <p className="eyebrow">Admin</p>
                  <h3>Users</h3>
                </div>
                <span className="pill">{users.length}</span>
              </div>

              <div className="admin-table">
                <div className="admin-row admin-head">
                  <span>User</span>
                  <span>Role</span>
                  <span>Tasks</span>
                  <span>Action</span>
                </div>
                {users.map((user) => (
                  <div className="admin-row" key={user.id}>
                    <div>
                      <strong>{user.name}</strong>
                      <p>{user.email}</p>
                    </div>
                    <select
                      value={roleDrafts[user.id] ?? user.role}
                      onChange={(event) =>
                        setRoleDrafts((previous) => ({
                          ...previous,
                          [user.id]: event.target.value as Role,
                        }))
                      }
                    >
                      <option value="USER">USER</option>
                      <option value="ADMIN">ADMIN</option>
                    </select>
                    <span>{user._count.tasks}</span>
                    <button
                      className="ghost-button"
                      disabled={busy || (roleDrafts[user.id] ?? user.role) === user.role}
                      type="button"
                      onClick={() => void handleRoleUpdate(user.id)}
                    >
                      Save
                    </button>
                  </div>
                ))}
              </div>
            </section>
          ) : null}
        </>
      ) : (
        <section className="card auth-card">
          <div className="auth-switch">
            <button
              className={authMode === "login" ? "switch-active" : ""}
              type="button"
              onClick={() => setAuthMode("login")}
            >
              Login
            </button>
            <button
              className={authMode === "register" ? "switch-active" : ""}
              type="button"
              onClick={() => setAuthMode("register")}
            >
              Register
            </button>
          </div>

          {authMode === "login" ? (
            <form className="stacked-form" onSubmit={handleLogin}>
              <h3>Login</h3>
              <label>
                Email
                <input
                  required
                  type="email"
                  value={loginForm.email}
                  onChange={(event) => setLoginForm((previous) => ({ ...previous, email: event.target.value }))}
                />
              </label>
              <label>
                Password
                <input
                  required
                  type="password"
                  value={loginForm.password}
                  onChange={(event) => setLoginForm((previous) => ({ ...previous, password: event.target.value }))}
                />
              </label>
              <button className="primary-button" disabled={busy} type="submit">
                Login
              </button>
            </form>
          ) : (
            <form className="stacked-form" onSubmit={handleRegister}>
              <h3>Register</h3>
              <label>
                Name
                <input
                  required
                  value={registerForm.name}
                  onChange={(event) => setRegisterForm((previous) => ({ ...previous, name: event.target.value }))}
                />
              </label>
              <label>
                Email
                <input
                  required
                  type="email"
                  value={registerForm.email}
                  onChange={(event) => setRegisterForm((previous) => ({ ...previous, email: event.target.value }))}
                />
              </label>
              <label>
                Password
                <input
                  required
                  type="password"
                  value={registerForm.password}
                  onChange={(event) => setRegisterForm((previous) => ({ ...previous, password: event.target.value }))}
                />
              </label>
              <p className="hint">Same password rules as the backend.</p>
              <button className="primary-button" disabled={busy} type="submit">
                Register
              </button>
            </form>
          )}
        </section>
      )}
    </main>
  );
}
