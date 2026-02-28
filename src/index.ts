import express, { Request, Response, NextFunction } from "express";
import { registerUser, loginUser, verifyToken } from "./auth";
import { LoginRequest, RegisterRequest } from "./types";

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

app.post("/register", async (req: Request, res: Response) => {
  const { username, password }: RegisterRequest = req.body;

  if (!username || !password) {
    res.status(400).json({ error: "Username and password are required" });
    return;
  }

  if (password.length < 6) {
    res.status(400).json({ error: "Password must be at least 6 characters" });
    return;
  }

  try {
    const user = await registerUser(username, password);
    res.status(201).json({ message: "User registered successfully", username: user.username });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Registration failed";
    res.status(409).json({ error: message });
  }
});

app.post("/login", async (req: Request, res: Response) => {
  const { username, password }: LoginRequest = req.body;

  if (!username || !password) {
    res.status(400).json({ error: "Username and password are required" });
    return;
  }

  try {
    const token = await loginUser(username, password);
    res.json({ token, username });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Login failed";
    res.status(401).json({ error: message });
  }
});

app.get("/profile", (req: Request, res: Response) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authorization token required" });
    return;
  }

  const token = authHeader.slice(7);
  try {
    const payload = verifyToken(token);
    res.json({ id: payload.id, username: payload.username });
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
