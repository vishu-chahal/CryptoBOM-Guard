import DependencyGraph from "./DependencyGraph.jsx";
import { useEffect, useState } from "react";
import * as d3 from "d3";

const COLORS = { CRITICAL: "#c62828", HIGH: "#ef6c00", MEDIUM: "#f9a825", LOW: "#2e7d32" };

function RiskChart({ assets }) {
  const row = 24;
  const x = d3.scaleLinear([0, 100], [220, 760]);
  return (
    <svg viewBox={`0 0 800 ${assets.length * row}`}>
      {assets.map((a, i) => (
        <g key={a.asset} transform={`translate(0,${i * row})`}>
          <text x="212" y="16" textAnchor="end">{a.asset}</text>
          <rect x={x(0)} y="4" height="16" width={x(a.score) - x(0)} fill={COLORS[a.rating]} />
          <text x={x(a.score) + 6} y="16">{a.score}</text>
        </g>
      ))}
    </svg>
  );
}

export default function App() {
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(null);

  useEffect(() => {
    fetch("data/risk_report.json")
      .then((r) => r.json())
      .then(setReport)
      .catch(() => setError("Could not load data/risk_report.json"));
  }, []);

  if (error) return <p>{error}</p>;
  if (!report) return <p>Loading...</p>;
  const selected = report.assets.find((a) => a.asset === open);

  return (
    <main>
      <h1>CryptoBOM-Guard</h1>
      <div className="score">{report.readiness_score} / 100</div>
      <p>Quantum Readiness Score (100 means fully ready)</p>

      <h2>Risk by asset</h2>
      <RiskChart assets={report.assets} />

      <h2>Crypto library dependencies (click a node)</h2>
      <DependencyGraph />

      <h2>Assets (click a row for findings)</h2>
      <table>
        <thead><tr><th>Asset</th><th>Tier</th><th>Data kept (years)</th><th>Rating</th></tr></thead>
        <tbody>
          {report.assets.map((a) => (
            <tr key={a.asset} className="row" onClick={() => setOpen(a.asset)}>
              <td>{a.asset}</td><td>{a.tier}</td><td>{a.retention_years}</td>
              <td style={{ color: COLORS[a.rating] }}>{a.rating}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {selected && (
        <>
          <h2>{selected.asset}</h2>
          <table>
            <thead><tr><th>Algorithm</th><th>Location</th><th>Score</th><th>Recommendation</th></tr></thead>
            <tbody>
              {selected.findings.map((f, i) => (
                <tr key={i}>
                  <td>{f.algorithm}</td>
                  <td>{f.file.replaceAll("\\", "/")}{f.line ? `:${f.line}` : ""}</td>
                  <td>{f.score}</td><td>{f.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </main>
  );
}
