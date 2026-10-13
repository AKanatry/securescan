// Corpus: a Next.js app-router route handler: one exported function per HTTP verb.
import { NextResponse } from "next/server";
import { exec } from "child_process";

export async function POST(request: Request) {
  const body = await request.json();
  exec("optimize " + body.path); // VULN: SS002
  return NextResponse.json({ ok: true });
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  return NextResponse.redirect(url.searchParams.get("next")!); // VULN: SS009
}

export async function DELETE(request: Request) {
  const url = new URL(request.url);
  return NextResponse.redirect(new URL("/done", url.origin));
}
