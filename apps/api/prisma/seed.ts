import path from "node:path";

import { hash } from "@node-rs/argon2";
import { PrismaClient } from "@prisma/client";
import dotenv from "dotenv";

dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });

const prisma = new PrismaClient();

async function hashPassword(password: string) {
  return hash(password, {
    memoryCost: 19_456,
    outputLen: 32,
    parallelism: 1,
    timeCost: 2,
  });
}

async function main() {
  const adminEmail = process.env.SEED_ADMIN_EMAIL?.trim().toLowerCase();
  const adminPassword = process.env.SEED_ADMIN_PASSWORD?.trim();
  const adminName = process.env.SEED_ADMIN_NAME?.trim() ?? "Admin User";

  if (!adminEmail || !adminPassword) {
    console.log("Skipping admin seed because SEED_ADMIN_EMAIL or SEED_ADMIN_PASSWORD is not set.");
    return;
  }

  if (adminPassword.startsWith("replace_")) {
    console.log("Skipping admin seed because SEED_ADMIN_PASSWORD still uses the placeholder value.");
    return;
  }

  const passwordHash = await hashPassword(adminPassword);

  await prisma.user.upsert({
    where: { email: adminEmail },
    update: {
      name: adminName,
      passwordHash,
      role: "ADMIN",
    },
    create: {
      name: adminName,
      email: adminEmail,
      passwordHash,
      role: "ADMIN",
    },
  });

  console.log(`Admin user ensured for ${adminEmail}.`);
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
