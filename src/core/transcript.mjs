import fs from 'node:fs'
import path from 'node:path'

const MAX_TAIL_BYTES = 256 * 1024

function readTailLines(filePath) {
  let fd
  try {
    const stat = fs.statSync(filePath)
    if (!stat.isFile() || stat.size === 0) return []
    const start = Math.max(0, stat.size - MAX_TAIL_BYTES)
    const len = stat.size - start
    fd = fs.openSync(filePath, 'r')
    const buf = Buffer.alloc(len)
    fs.readSync(fd, buf, 0, len, start)
    let text = buf.toString('utf8')
    if (start > 0) {
      const nl = text.indexOf('\n')
      if (nl >= 0) text = text.slice(nl + 1)
    }
    return text.split(/\r?\n/).filter(Boolean)
  } catch {
    return []
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function extractTextFromEntry(entry) {
  if (!entry || typeof entry !== 'object') return ''
  // Antigravity format: { type: "PLANNER_RESPONSE", content: "..." }
  if (entry.type === 'PLANNER_RESPONSE' && typeof entry.content === 'string' && entry.content.trim()) {
    return entry.content
  }
  // Claude Code / generic JSONL format
  if (entry.type === 'assistant' || entry.role === 'assistant') {
    if (typeof entry.content === 'string' && entry.content.trim()) {
      return entry.content
    }
    if (entry.message && typeof entry.message.content === 'string' && entry.message.content.trim()) {
      return entry.message.content
    }
    const contentArr = Array.isArray(entry.content)
      ? entry.content
      : Array.isArray(entry.message?.content)
        ? entry.message.content
        : null
    if (contentArr) {
      const texts = contentArr
        .filter((part) => part && part.type === 'text' && typeof part.text === 'string')
        .map((part) => part.text)
      if (texts.length > 0) return texts.join('\n')
    }
  }
  // Codex rollout format
  if (entry.type === 'response_item' && entry.payload?.role === 'assistant' && Array.isArray(entry.payload.content)) {
    const texts = entry.payload.content
      .filter((part) => part && (part.type === 'output_text' || part.type === 'text') && typeof part.text === 'string')
      .map((part) => part.text)
    if (texts.length > 0) return texts.join('\n')
  }
  return ''
}

export function extractFinalAssistantMessage({ payload = {} } = {}) {
  // Prefer direct inline message fields provided by Claude Code / Codex hooks
  for (const field of ['last_assistant_message', 'lastAssistantMessage', 'finalMessage', 'assistantMessage']) {
    if (typeof payload[field] === 'string' && payload[field].trim()) {
      return payload[field]
    }
  }

  // Fallback to transcriptPath / transcript_path
  const transcriptPath = payload.transcriptPath || payload.transcript_path
  if (!transcriptPath || typeof transcriptPath !== 'string') return ''

  const candidates = []
  const dir = path.dirname(transcriptPath)
  const base = path.basename(transcriptPath)
  if (base === 'transcript.jsonl') {
    candidates.push(path.join(dir, 'transcript_full.jsonl'))
  }
  candidates.push(transcriptPath)

  for (const candidate of candidates) {
    const lines = readTailLines(candidate)
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const entry = JSON.parse(lines[i])
        const msg = extractTextFromEntry(entry)
        if (msg) return msg
      } catch {
        // Ignore truncated/non-JSON line
      }
    }
  }
  return ''
}
