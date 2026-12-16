// Small display helpers shared by the views.

/** "block_ip" → "block IP" */
export const humanize = (s: string) => s.replace(/_/g, " ").replace(/\bip\b/gi, "IP");

/** "brute_force" → "Brute force" */
export const sentence = (s: string) => {
  const h = humanize(s);
  return h.charAt(0).toUpperCase() + h.slice(1);
};

/** Unix seconds → "3 min ago" */
export function ago(unixSeconds: number): string {
  const s = Math.max(0, Math.round(Date.now() / 1000 - unixSeconds));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** Epoch milliseconds → "14:32:05" */
export const clock = (ms: number) =>
  new Date(ms).toLocaleTimeString([], { hour12: false });
