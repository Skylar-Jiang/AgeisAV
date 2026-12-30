import { engines } from '@/lib/api';

export type MapEngine = { id: string; state: 'hit' | 'clear' | 'abstain'; caption: string };
export type MapSource = { engine: string; label: string; count?: number };

const W = 760, H = 430, CX = W / 2, CY = 218, RX = 178, RY = 146, NODE = 25, GLOBE = 128;
const angle = (index: number) => (-90 + index * 72) * Math.PI / 180;
const clip = (text: string, max: number) => text.length > max ? text.slice(0, max - 1) + '…' : text;

// Dotted globe: latitude rings seen from slightly above, lit from the upper left.
const GLOBE_DOTS = (() => {
  const dots: { x: number; y: number; o: number }[] = [];
  const tilt = 0.38;
  for (let lat = -84; lat <= 84; lat += 9) {
    const phi = lat * Math.PI / 180, count = Math.max(6, Math.round(46 * Math.cos(phi)));
    for (let i = 0; i < count; i++) {
      const lon = i / count * 2 * Math.PI;
      const x = Math.cos(phi) * Math.sin(lon), y0 = Math.sin(phi), z0 = Math.cos(phi) * Math.cos(lon);
      const y = y0 * Math.cos(tilt) - z0 * Math.sin(tilt), z = y0 * Math.sin(tilt) + z0 * Math.cos(tilt);
      if (z < 0) continue;
      dots.push({ x: +(CX + x * GLOBE).toFixed(1), y: +(CY - y * GLOBE).toFixed(1), o: +(0.12 + 0.5 * z * Math.max(0.25, 0.6 - 0.5 * x + 0.4 * y)).toFixed(2) });
    }
  }
  return dots;
})();

/**
 * Where a verdict came from: the sample sits in the core, each engine on the ring,
 * and the concrete evidence (rule, signature, reference hash, model) branches off the engine that fired.
 */
export function SourceMap({ nodes, sources, coreLabel, coreValue, coreTone = 'info' }: { nodes: MapEngine[]; sources: MapSource[]; coreLabel: string; coreValue: string; coreTone?: string }) {
  const core = coreTone === 'critical' ? ['#ff9d9d', '#c23d45', '#4a151b'] : coreTone === 'review' ? ['#f0cf9a', '#a87c3f', '#3d2b14'] : ['#b4a6ff', '#5b4bc4', '#241d4f'];
  return <div className="source-map">
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`检测来源图：${nodes.filter(node => node.state === 'hit').map(node => engines.find(e => e.id === node.id)?.name).join('、') || '没有引擎'}产生风险信号`}>
      <defs>
        <radialGradient id="coreGradient" cx="40%" cy="35%"><stop offset="0%" stopColor={core[0]}/><stop offset="55%" stopColor={core[1]}/><stop offset="100%" stopColor={core[2]}/></radialGradient>
        <radialGradient id="globeGlow"><stop offset="0%" stopColor={core[1]} stopOpacity=".3"/><stop offset="100%" stopColor={core[1]} stopOpacity="0"/></radialGradient>
        <radialGradient id="hitGradient" gradientUnits="userSpaceOnUse" cx={CX} cy={CY} r={RX}><stop offset="25%" stopColor={core[0]}/><stop offset="100%" stopColor="#dcae6c"/></radialGradient>
      </defs>
      <circle cx={CX} cy={CY} r={GLOBE + 24} fill="url(#globeGlow)"/>
      <circle className="globe-edge" cx={CX} cy={CY} r={GLOBE}/>
      {GLOBE_DOTS.map((dot, index) => <circle key={index} className="bg-dot" cx={dot.x} cy={dot.y} r={1.25} opacity={dot.o}/>)}
      {engines.map((engine, index) => {
        const node = nodes.find(item => item.id === engine.id) ?? { id: engine.id, state: 'abstain' as const, caption: '未返回' };
        const a = angle(index), x = CX + RX * Math.cos(a), y = CY + RY * Math.sin(a);
        const all = sources.filter(source => source.engine === engine.id), own = all.slice(0, 3);
        // The top engine is labelled on its right so that its link stays clear; its evidence goes to the left.
        const top = index === 0, side = top || Math.cos(a) < 0 ? -1 : 1;
        const lines = own.map(source => ({ title: source.label, text: source.label, count: source.count && source.count > 1 ? ` ×${source.count}` : '' }));
        if (all.length > own.length) lines.push({ title: '', text: `另有 ${all.length - own.length} 条`, count: '' });
        const sx = x + side * (NODE + 34), room = Math.floor((side > 0 ? W - sx - 10 : sx - 10) / 6.9);
        return <g key={engine.id}>
          <path className="link" data-hit={node.state === 'hit'} d={`M${CX},${CY} Q${(CX + x) / 2 + 26 * Math.sin(a)},${(CY + y) / 2 - 26 * Math.cos(a)} ${x},${y}`}/>
          {lines.map((line, i) => {
            const sy = y + (i - (lines.length - 1) / 2) * 21;
            return <g key={i} className="sat">
              <path className="link-sat" d={`M${x + side * NODE},${y} C${x + side * (NODE + 18)},${y} ${sx - side * 18},${sy} ${sx},${sy}`}/>
              <circle cx={sx} cy={sy} r={3}/>
              <text x={sx + side * 9} y={sy + 4} textAnchor={side > 0 ? 'start' : 'end'}>{clip(line.text, room - line.count.length)}{line.count}</text>
              {line.title && <title>{line.title}</title>}
            </g>;
          })}
          <g className="node" data-hit={node.state === 'hit'} data-state={node.state}>
            <circle cx={x} cy={y} r={NODE}/>
            <text className="short" x={x} y={y + 4.5} textAnchor="middle">{engine.short}</text>
            {top ? <><text x={x + NODE + 12} y={y - 2}>{engine.name}</text><text className="sub" x={x + NODE + 12} y={y + 15}>{node.caption}</text></>
              : <><text x={x} y={y + NODE + 18} textAnchor="middle">{engine.name}</text><text className="sub" x={x} y={y + NODE + 34} textAnchor="middle">{node.caption}</text></>}
          </g>
        </g>;
      })}
      <circle className="pulse" cx={CX} cy={CY} r={46} stroke={core[0]}/>
      <circle className="core-ring" cx={CX} cy={CY} r={52} stroke={core[0]}/>
      <circle className="core" cx={CX} cy={CY} r={41}/>
      <text x={CX} y={CY + 4} textAnchor="middle" fill="white" fontSize={/^\d+$/.test(coreValue) ? 27 : coreValue.length > 3 ? 14 : 19} fontWeight="600">{coreValue}</text>
      <text x={CX} y={CY + 21} textAnchor="middle" fill="white" fillOpacity=".78" fontSize="10.5">{coreLabel}</text>
    </svg>
    <div className="legend"><span><i style={{ border: '2px solid var(--amber)' }}/>产生风险信号的引擎</span><span><i style={{ background: 'var(--amber)' }}/>具体证据</span><span><i style={{ border: '1px solid #4a4e5d' }}/>未产生信号</span><span><i style={{ border: '1px dashed var(--faint)' }}/>弃权（不计阴性）</span></div>
  </div>;
}
