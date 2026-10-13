// Corpus: a Next.js pages-router API route. The default export is the endpoint.
import type { NextApiRequest, NextApiResponse } from "next";
import { exec } from "child_process";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  exec(`convert ${req.query.file} out.png`); // VULN: SS002
  res.status(200).json({ queued: true });
}

export function notAnEndpoint(req: NextApiRequest, name: string) {
  exec(`convert ${req.query.file} out.png`);
}
