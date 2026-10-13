// Holdout (TypeScript): a layered Express app with typed handlers, a service class and an exported router factory.
import { Router, Request, Response } from "express";
import { Pool } from "pg";
import { exec } from "child_process";
import jwt from "jsonwebtoken";
import * as crypto from "crypto";

export interface Account {
  id: number;
  email: string;
}

export class AccountService {
  constructor(private readonly db: Pool, private readonly secret: string) {}

  async byEmail(email: string): Promise<Account | null> {
    const res = await this.db.query("SELECT id, email FROM accounts WHERE email = '" + email + "'"); // VULN: SS001
    return res.rows[0] ?? null;
  }

  async byId(id: number): Promise<Account | null> {
    const res = await this.db.query("SELECT id, email FROM accounts WHERE id = $1", [id]);
    return res.rows[0] ?? null;
  }

  sign(account: Account): string {
    return jwt.sign({ sub: account.id }, this.secret, { expiresIn: "1h" });
  }

  verify(token: string): jwt.JwtPayload {
    return jwt.verify(token, this.secret, { algorithms: ["HS256", "none"] }) as jwt.JwtPayload; // VULN: SS029
  }

  backup(label: string): void {
    exec(`pg_dump --file=/backups/${label}.sql accounts`); // VULN: SS002
  }
}

export function accountRoutes(service: AccountService): Router {
  const router = Router();

  router.get("/accounts/by-email", async (req: Request, res: Response) => {
    const account = await service.byEmail(String(req.query.email));
    res.json(account);
  });

  router.get("/accounts/:id", async (req: Request, res: Response) => {
    const id = Number.parseInt(req.params.id, 10);
    res.json(await service.byId(id));
  });

  router.post("/accounts/backup", (req: Request, res: Response) => {
    service.backup(req.body.label);
    res.sendStatus(202);
  });

  router.get("/accounts/reset", (req: Request, res: Response) => {
    const code = crypto.randomInt(100000, 999999);
    res.json({ sent: true, hint: String(code).length });
  });

  router.get("/accounts/avatar", (req: Request, res: Response) => {
    res.set("Content-Type", "text/html");
    res.send(`<img src="${req.query.url}">`); // VULN: SS006
  });

  return router;
}
