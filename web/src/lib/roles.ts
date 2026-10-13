import type { Role } from "@/api/types";

const ORDER: Record<Role, number> = { viewer: 1, developer: 2, maintainer: 3, owner: 4 };

export const ROLE_LABEL: Record<Role, string> = { viewer: "Viewer", developer: "Developer", maintainer: "Maintainer", owner: "Owner" };

/** Does `role` allow at least what `need` allows? An unknown role (data not loaded yet) allows nothing. */
export function atLeast(role: Role | undefined | null, need: Role): boolean {
  return !!role && ORDER[role] >= ORDER[need];
}
