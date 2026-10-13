// Benchmark corpus (TypeScript): classes, dependency injection by constructor parameter properties, async/await, typed handlers.
import express, { Request, Response, NextFunction } from "express";
import { exec } from "child_process";
import * as fs from "fs";
import { Pool } from "pg";

interface Report {
  id: number;
  title: string;
}

type Handler = (req: Request, res: Response) => Promise<void>;

export class ReportRepository {
  constructor(private readonly pool: Pool) {}

  async findByOwner(owner: string): Promise<Report[]> {
    const result = await this.pool.query(`SELECT * FROM reports WHERE owner = '${owner}'`); // VULN: SS001
    return result.rows;
  }

  async findById(id: number): Promise<Report | undefined> {
    const result = await this.pool.query("SELECT * FROM reports WHERE id = $1", [id]);
    return result.rows[0];
  }
}

export class ExportService {
  private baseDir = "/srv/exports";

  exportTo(format: string, name: string): void {
    exec(`exporter --format ${format} --out ${this.baseDir}/${name}`); // VULN: SS002
  }

  read(name: string): string {
    return fs.readFileSync(this.baseDir + "/" + name, "utf8"); // VULN: SS004
  }

  readSafe(name: string): string {
    const clean = name.replace(/[^a-z0-9_.-]/gi, "");
    return fs.readFileSync(`${this.baseDir}/${clean.replace(/\.\./g, "")}`, "utf8");
  }
}

const router = express.Router();
const repo = new ReportRepository(new Pool());
const exporter = new ExportService();

router.get("/reports", async (req: Request, res: Response) => {
  const reports = await repo.findByOwner(req.query.owner as string);
  res.json(reports);
});

router.get("/reports/:id", async (req: Request, res: Response) => {
  const report = await repo.findById(Number(req.params.id));
  res.json(report);
});

router.post("/export", (req: Request, res: Response, next: NextFunction) => {
  exporter.exportTo(req.body.format, req.body.name);
  res.sendStatus(202);
});

router.get("/export/:name", (req: Request, res: Response) => {
  const content = exporter.read(req.params.name!);
  res.type("text/plain").send(content);
});

const handler: Handler = async (req, res) => {
  const owner = (req.headers["x-owner"] as string) ?? "nobody";
  const reports = await repo.findByOwner(owner);
  res.json(reports);
};
router.get("/mine", handler);

export default router;
