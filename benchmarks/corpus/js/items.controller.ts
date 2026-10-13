// Benchmark corpus (TypeScript): a NestJS controller. The decorated parameters are the attacker input.
import { Body, Controller, Get, Param, Post, Query } from "@nestjs/common";
import { exec } from "child_process";
import { Pool } from "pg";

@Controller("items")
export class ItemsController {
  constructor(private readonly db: Pool) {}

  @Get(":id")
  async find(@Param("id") id: string) {
    const { rows } = await this.db.query("SELECT * FROM items WHERE id = " + id); // VULN: SS001
    return rows[0];
  }

  @Get()
  async search(@Query("q") q: string, @Query("limit") limit: string) {
    const { rows } = await this.db.query(`SELECT * FROM items WHERE name ILIKE '%${q}%' LIMIT 20`); // VULN: SS001
    return rows;
  }

  @Post("convert")
  convert(@Body() dto: { source: string }) {
    exec(`convert ${dto.source} out.png`); // VULN: SS002
    return { queued: true };
  }

  @Get("safe/:id")
  async findSafe(@Param("id") id: string) {
    const { rows } = await this.db.query("SELECT * FROM items WHERE id = $1", [id]);
    return rows[0];
  }

  @Get("count")
  async count() {
    const { rows } = await this.db.query("SELECT count(*) FROM items");
    return rows[0];
  }

  helper(label: string) {
    exec("echo " + label);
  }
}
