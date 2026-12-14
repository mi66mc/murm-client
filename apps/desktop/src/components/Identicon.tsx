import React from "react";

interface IdenticonProps {
  pubkey: string;
  size?: number;
  className?: string;
}

/**
 * Deterministic 100% local SVG identicon derived from a 64-char hex Ed25519 pubkey.
 * Zero external requests (MIP-09 safe).
 */
export const Identicon: React.FC<IdenticonProps> = React.memo(({
  pubkey,
  size = 24,
  className = "",
}) => {
  const clean = (pubkey || "0000000000000000").toLowerCase().replace(/[^0-9a-f]/g, "0");
  const byteAt = (i: number) => {
    const idx = (i * 2) % Math.max(2, clean.length - 1);
    return parseInt(clean.slice(idx, idx + 2), 16) || 0;
  };

  // Pick a refined editorial hue & muted saturation from the first bytes
  const hue = Math.round((byteAt(0) / 255) * 360);
  const fg = `hsl(${hue}, 44%, 44%)`;
  const bg = `hsl(${hue}, 32%, 92%)`;

  // 5x5 horizontally symmetric matrix (15 bits from bytes 2..4)
  const cells: Array<{ x: number; y: number }> = [];
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 3; col++) {
      const bitIndex = row * 3 + col;
      const b = byteAt(2 + Math.floor(bitIndex / 8));
      const on = ((b >> (bitIndex % 8)) & 1) === 1;
      if (on) {
        cells.push({ x: col, y: row });
        if (col !== 2) {
          cells.push({ x: 4 - col, y: row });
        }
      }
    }
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 7 7"
      className={`identicon ${className}`}
      aria-hidden="true"
    >
      <rect width="7" height="7" rx="1.6" fill={bg} />
      {cells.map((c, idx) => (
        <rect
          key={idx}
          x={c.x + 1}
          y={c.y + 1}
          width="1"
          height="1"
          rx="0.18"
          fill={fg}
        />
      ))}
    </svg>
  );
});
