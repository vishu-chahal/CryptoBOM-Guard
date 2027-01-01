import { useEffect, useState } from "react";
import * as d3 from "d3";

// Each service on the left, the cryptographic algorithms and libraries it uses on the right.
export default function DependencyGraph() {
  const [rows, setRows] = useState([]);
  const [active, setActive] = useState(null);

  useEffect(() => {
    fetch("data/dependencies.json").then((r) => r.json()).then(setRows).catch(() => setRows([]));
  }, []);

  if (!rows.length) return <p>No dependency data.</p>;

  const services = [...new Set(rows.map((r) => r.service))].sort();
  const targets = [...new Map(rows.map((r) => [r.target, r])).values()]
    .sort((a, b) => a.kind.localeCompare(b.kind) || a.target.localeCompare(b.target));
  const links = [...new Set(rows.map((r) => `${r.service}|${r.target}`))].map((k) => k.split("|"));
  const height = Math.max(services.length, targets.length) * 34;
  const left = d3.scalePoint(services, [20, height - 20]);
  const right = d3.scalePoint(targets.map((t) => t.target), [20, height - 20]);
  const path = d3.linkHorizontal();
  const on = (s, t) => !active || active === s || active === t;
  const lit = (n) => !active || links.some(([s, t]) => on(s, t) && (s === n || t === n));
  const color = (t) => t.kind === "library" ? "#6a1b9a" : t.risk === "HIGH" ? "#c62828" : "#2e7d32";

  const node = (name, x, y, anchor, fill) => (
    <g key={name} opacity={lit(name) ? 1 : 0.25} style={{ cursor: "pointer" }}
       onClick={() => setActive(active === name ? null : name)}>
      <circle cx={x} cy={y} r="7" fill={fill} />
      <text x={anchor === "end" ? x - 12 : x + 12} y={y + 4} textAnchor={anchor}>{name}</text>
    </g>
  );

  return (
    <>
      <p>Red: weak algorithm. Green: safe or stronger algorithm. Purple: library.</p>
      <svg viewBox={`0 0 800 ${height}`}>
        {links.map(([s, t]) => (
          <path key={s + t} fill="none" stroke="#607d8b" strokeWidth="1.2" opacity={on(s, t) ? 0.6 : 0.06}
                d={path({ source: [230, left(s)], target: [530, right(t)] })} />
        ))}
        {services.map((s) => node(s, 230, left(s), "end", "#1565c0"))}
        {targets.map((t) => node(t.target, 530, right(t.target), "start", color(t)))}
      </svg>
    </>
  );
}
