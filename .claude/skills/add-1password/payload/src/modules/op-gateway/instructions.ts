/**
 * The op-gateway block in an attached group's `instructions.prepend.md`.
 *
 * attach adds the block from `op-gateway/agent-instructions.md`; detach removes
 * it. The block sits between BEGIN/END markers, so adding it again replaces it
 * and removing it leaves the rest of the file untouched. A group that was never
 * attached never sees it. The composed project document picks the change up
 * on the group's next restart.
 */
import fs from 'fs';
import path from 'path';

import { GROUPS_DIR } from '../../config.js';
import { getAgentGroup } from '../../db/agent-groups.js';
import { PERSONA_PREPEND_FILE } from '../../group-persona.js';

const BEGIN = '<!-- BEGIN op-gateway -->';
const END = '<!-- END op-gateway -->';
const BLOCK_RE = /\n*<!-- BEGIN op-gateway -->[\s\S]*?<!-- END op-gateway -->\n?/g;

let blockPath = path.resolve(process.cwd(), 'op-gateway', 'agent-instructions.md');
let groupsDir = GROUPS_DIR;

export function setInstructionsPathsForTests(paths: { block?: string; groupsDir?: string }): void {
  if (paths.block) blockPath = paths.block;
  if (paths.groupsDir) groupsDir = paths.groupsDir;
}

function readBlock(): string {
  const text = fs.readFileSync(blockPath, 'utf8');
  const start = text.indexOf(BEGIN);
  const end = text.indexOf(END);
  if (start < 0 || end < start) throw new Error(`${blockPath} has no ${BEGIN} … ${END} block`);
  return text.slice(start, end + END.length);
}

async function prependFile(groupId: string): Promise<string | null> {
  const group = await getAgentGroup(groupId);
  return group ? path.join(groupsDir, group.folder, PERSONA_PREPEND_FILE) : null;
}

function strip(text: string): string {
  return text.replace(BLOCK_RE, '\n').replace(/^\n+/, '').replace(/\n+$/, '\n');
}

function write(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.op-gateway.tmp`;
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
}

/** Adds (or replaces) the block at the end of the group's standing instructions. */
export async function installInstructions(groupId: string): Promise<void> {
  const file = await prependFile(groupId);
  if (!file) throw new Error(`agent group ${groupId} not found`);
  const block = readBlock();
  const rest = fs.existsSync(file) ? strip(fs.readFileSync(file, 'utf8')) : '';
  write(file, rest.trim() ? `${rest.replace(/\n*$/, '')}\n\n${block}\n` : `${block}\n`);
}

/** Removes the block; returns false when there was nothing to remove. */
export async function removeInstructions(groupId: string): Promise<boolean> {
  const file = await prependFile(groupId);
  if (!file || !fs.existsSync(file)) return false;
  const text = fs.readFileSync(file, 'utf8');
  if (!text.includes(BEGIN)) return false;
  const rest = strip(text);
  write(file, rest.trim() ? rest : '');
  return true;
}
