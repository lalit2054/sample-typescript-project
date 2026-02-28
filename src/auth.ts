import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { User } from "./types";

const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-in-production";
const SALT_ROUNDS = 10;

// In-memory user store (replace with a database in production)
const users: Map<string, User> = new Map();

export async function registerUser(
  username: string,
  password: string
): Promise<User> {
  if (users.has(username)) {
    throw new Error("Username already exists");
  }

  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  const user: User = {
    id: Date.now().toString(),
    username,
    passwordHash,
  };

  users.set(username, user);
  return user;
}

export async function loginUser(
  username: string,
  password: string
): Promise<string> {
  const user = users.get(username);
  if (!user) {
    throw new Error("Invalid username or password");
  }

  const isValid = await bcrypt.compare(password, user.passwordHash);
  if (!isValid) {
    throw new Error("Invalid username or password");
  }

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, {
    expiresIn: "1h",
  });

  return token;
}

export function verifyToken(token: string): { id: string; username: string } {
  return jwt.verify(token, JWT_SECRET) as { id: string; username: string };
}
