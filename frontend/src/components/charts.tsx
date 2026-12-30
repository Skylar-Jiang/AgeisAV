import { engines, ScanReport } from '@/lib/api';

type Peak = { tone: 'critical' | 'review' | 'quiet' | 'none'; name: string };
const PEAK_HEIGHT = { critical: 1, review: 0.72, quiet: 0.2, none: 0.07 };
const PEAK_COLOR = { critical: [239, 92, 92], review: [214, 170, 105] };

/** Terrain of the recent files, oldest on the left: files with a risk signal rise and take their verdict colour. */
export function PostureMesh({ peaks }: { peaks: Peak[] }) {
  const cols = 46, rows = 20, width = 480, height = 250;
  const shown = peaks.slice(-24);
  const centers = shown.map((peak, index) => ({ ...peak, x: 0.06 + 0.88 * (index + 0.5) / shown.length, y: 0.3 + 0.5 * ((index * 0.618 + 0.2) % 1), h: PEAK_HEIGHT[peak.tone] }));
  const bump = (peak: typeof centers[number], u: number, v: number) => peak.h * Math.exp(-((u - peak.x) ** 2 / 0.0022 + (v - peak.y) ** 2 / 0.012));
  const project = (u: number, v: number) => {
    const depth = 0.62 + 0.38 * v;
    const rise = Math.min(1.05, centers.reduce((sum, peak) => sum + bump(peak, u, v), 0)) + 0.035 * Math.sin(u * 11 + v * 3) * Math.cos(v * 8);
    return [width / 2 + (u - 0.5) * width * depth * 1.12, height * 0.46 + v * height * 0.48 - rise * 118 * depth];
  };
  const cells: React.ReactNode[] = [];
  // Back to front with an opaque fill, so near slopes hide what is behind them.
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
    const corners = [[c, r], [c + 1, r], [c + 1, r + 1], [c, r + 1]].map(([x, y]) => project(x / cols, y / rows));
    const u = (c + 0.5) / cols, v = (r + 0.5) / rows;
    let color = [143, 124, 248], heat = 0;
    for (const peak of centers) if (peak.tone === 'critical' || peak.tone === 'review') {
      const near = Math.min(1, bump(peak, u, v) / peak.h * 1.5);
      if (near > heat) { heat = near; color = [143, 124, 248].map((base, i) => Math.round(base + (PEAK_COLOR[peak.tone as 'critical' | 'review'][i] - base) * near)); }
    }
    cells.push(<polygon key={`${r}-${c}`} points={corners.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ')} fill="#0e0d16" stroke={`rgb(${color.join(',')})`} strokeOpacity={(0.16 + 0.34 * v + 0.45 * heat).toFixed(2)} strokeWidth={0.7}/>);
  }
  return <svg className="mesh" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="xMidYMax meet" aria-hidden="true">
    {cells}
    {centers.filter(peak => peak.tone === 'critical' || peak.tone === 'review').map((peak, index) => {
      const [x, y] = project(peak.x, peak.y);
      return <circle key={index} cx={x} cy={y} r={2.6} fill={`rgb(${PEAK_COLOR[peak.tone as 'critical' | 'review'].join(',')})`}><title>{peak.name}</title></circle>;
    })}
  </svg>;
}

/** Semicircle meter for the LightGBM score against its frozen threshold. */
export function ScoreGauge({ score, threshold }: { score: number | null; threshold: number | null }) {
  const r = 88, cx = 120, cy = 116;
  const at = (t: number, radius: number) => [cx + radius * Math.cos(Math.PI * (1 - t)), cy - radius * Math.sin(Math.PI * (1 - t))];
  const arc = (from: number, to: number, radius = r) => { const [x1, y1] = at(from, radius), [x2, y2] = at(to, radius); return `M${x1.toFixed(2)},${y1.toFixed(2)} A${radius},${radius} 0 0 1 ${x2.toFixed(2)},${y2.toFixed(2)}`; };
  const clamp = (value: number) => Math.max(0.005, Math.min(1, value));
  const over = score != null && threshold != null && score >= threshold;
  const mark = threshold == null ? null : { from: at(clamp(threshold), r - 13), to: at(clamp(threshold), r + 13) };
  return <svg viewBox="0 0 240 134" role="img" aria-label={score == null ? '模型未给出分数' : `模型分数 ${score.toFixed(3)}，阈值 ${threshold}`}>
    <defs>
      <linearGradient id="gaugeGradient"><stop offset="0%" stopColor="#4b3fa8"/><stop offset="100%" stopColor="#b3a5ff"/></linearGradient>
      <linearGradient id="gaugeOver"><stop offset="0%" stopColor="#5b4bc4"/><stop offset="100%" stopColor="#dcae6c"/></linearGradient>
    </defs>
    <path className="track" d={arc(0, 1)} fill="none" strokeWidth={16} strokeLinecap="round"/>
    {score != null && <path d={arc(0, clamp(score))} fill="none" stroke={`url(#${over ? 'gaugeOver' : 'gaugeGradient'})`} strokeWidth={16} strokeLinecap="round"/>}
    {/* Everything beyond this thin outer arc is above the frozen threshold. */}
    {threshold != null && threshold < 0.995 && <path d={arc(clamp(threshold), 1, r + 13)} fill="none" stroke="#c9a36a" strokeOpacity=".55" strokeWidth={2}/>}
    {mark && <line className="needle" x1={mark.from[0]} y1={mark.from[1]} x2={mark.to[0]} y2={mark.to[1]}/>}
    <text x={cx} y={cy - 22} textAnchor="middle" fill="white" fontSize="32" fontWeight="600" letterSpacing="-.5">{score == null ? '—' : score.toFixed(3)}</text>
    <text x={cx} y={cy - 2} textAnchor="middle" fill={over ? '#dcb981' : '#9a9dab'} fontSize="12">{score == null ? '模型弃权' : over ? '超过冻结阈值' : '低于冻结阈值'}</text>
    <text x={cx - r} y={cy + 17} textAnchor="middle" fill="#7b7f8d" fontSize="10">0</text><text x={cx + r} y={cy + 17} textAnchor="middle" fill="#7b7f8d" fontSize="10">1</text>
  </svg>;
}

export function Ticks({ values, total = 24 }: { values: ('hit' | 'on' | 'off')[]; total?: number }) {
  const padded = [...values.slice(-total)];
  while (padded.length < total) padded.unshift('off');
  return <div className="ticks" aria-hidden="true">{padded.map((value, index) => <i key={index} data-on={value !== 'off'} data-hit={value === 'hit'} style={{ height: value === 'off' ? '30%' : value === 'hit' ? '100%' : '60%' }}/>)}</div>;
}

/** One lamp per engine, so a list row already shows where its signal came from. */
export function EngineLamps({ report }: { report: ScanReport | null }) {
  if (!report) return <span className="lamps"/>;
  const state = (id: string) => { const result = report.engines[id]; return result?.risk_signal ? 'hit' : result && ['matched', 'no_match'].includes(result.status) ? 'clear' : 'abstain'; };
  const text = { hit: '产生风险信号', clear: '未产生风险信号', abstain: '弃权' };
  return <span className="lamps" role="img" aria-label={engines.map(engine => `${engine.name} ${text[state(engine.id)]}`).join('，')}>
    {engines.map(engine => <i key={engine.id} data-state={state(engine.id)} title={`${engine.name} · ${text[state(engine.id)]}`}>{engine.short}</i>)}
  </span>;
}

/** Share of each outcome in one bar; segments keep the order they are given in. */
export function SplitBar({ parts }: { parts: { key: string; count: number; kind: 'hit' | 'clear' | 'abstain' }[] }) {
  return <div className="split-bar" aria-hidden="true">{parts.filter(part => part.count).map(part => <i key={part.key} data-kind={part.kind} style={{ flexGrow: part.count }}/>)}</div>;
}
