import { privateContacts, withBook } from "../lib/contactBook";
import { getJSON, postJSON, putJSON, deleteJSON } from "./client";

export type Group = {
  id: string;
  name: string;
  rev: number;
  createdAt: string;
  updatedAt: string;
};

type GroupsListResponse = {
  groups: Group[];
};

export async function listGroups(): Promise<Group[]> {
  if (privateContacts()) return withBook((_, groups) => groups.sort((a, b) => a.name.localeCompare(b.name)), false);
  const res = await getJSON<GroupsListResponse>("/api/groups");
  return res.groups ?? [];
}

export function createGroup(name: string): Promise<Group> {
  if (privateContacts()) return withBook((_, groups) => {
    const now = new Date().toISOString();
    const group = { id: crypto.randomUUID(), name, createdAt: now, updatedAt: now, rev: 1 };
    groups.push(group);
    return group;
  });
  return postJSON<Group>("/api/groups", { name });
}

export function renameGroup(id: string, name: string): Promise<Group> {
  if (privateContacts()) return withBook((_, groups) => {
    const group = groups.find(g => g.id === id);
    if (!group) throw new Error("Group no longer exists.");
    group.name = name;
    group.updatedAt = new Date().toISOString();
    group.rev++;
    return group;
  });
  return putJSON<Group>(`/api/groups/${encodeURIComponent(id)}`, { name });
}

export function deleteGroup(id: string): Promise<{ ok: boolean; removed: boolean }> {
  if (privateContacts()) return withBook((rows, groups) => {
    const i = groups.findIndex(g => g.id === id);
    if (i >= 0) groups.splice(i, 1);
    for (const row of rows) row.groupIDs = row.groupIDs?.filter(g => g !== id);
    return { ok: true, removed: i >= 0 };
  });
  return deleteJSON<{ ok: boolean; removed: boolean }>(`/api/groups/${encodeURIComponent(id)}`);
}
