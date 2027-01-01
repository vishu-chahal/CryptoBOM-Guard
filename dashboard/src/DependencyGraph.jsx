import { useEffect, useState } from "react";
import * as d3 from "d3";

// Bipartite graph: each service on the left, the crypto libraries it imports on the right.
export default function DependencyGraph() {
  const [imports, setImports] = useState([]);
  const [active, setActive] = useState(null);

  useEffect(() => {
    fetch("data/dependencies.json").then((r) => r.json()).then(setImports).catch(() => setImports([]));
  }, []);

  if (!imports.length) return <p>No dependency data.</p>;

  const services = [...new Set(imports.map((i) => i.service))].sort();
  const libraries = [...new Set(imports.map((i) => i.family))].sort();
  const links = [...new Set(imports.map((i) => `${i.service}|${i.family}`))].map((k) => k.split("|"));
  const height = Math.max(services.length, libraries.length) * 40;
  const left = d3.scalePoint(services, [20, height - 20]);
  const right = d3.scalePoint(libraries, [20, height - 20]);
  const path = d3.linkHorizontal();
  const on = (s, l) => !active || active === s || active === l;
  const lit = (name) => !active || links.some(([s, l]) => on(s, l) && (s === name || l === name));

  const node = (name, x, y, anchor, color) => (
    <g key={name} opacity={lit(name) ? 1 : 0.25} style={{ cursor: "pointer" }}
       onClick={() => setActive(active === name ? null : name)}>
      <circle cx={x} cy={y} r="7" fill={color} />
      <text x={anchor === "end" ? x - 12 : x + 12} y={y + 4} textAnchor={anchor}>{name}</text>
    </g>
  );

  return (
    <svg viewBox={`0 0 800 ${height}`}>
      {links.map(([s, l]) => (
        <path key={s + l} fill="none" stroke="#607d8b" strokeWidth="1.5" opacity={on(s, l) ? 0.7 : 0.08}
              d={path({ source: [230, left(s)], target: [530, right(l)] })} />
      ))}
      {services.map((s) => node(s, 230, left(s), "end", "#1565c0"))}
      {libraries.map((l) => node(l, 530, right(l), "start", "#6a1b9a"))}
    </svg>
  );
}
