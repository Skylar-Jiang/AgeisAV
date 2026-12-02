'use client';
import { useApi } from '@/lib/use-api';
import { msText, bytesText } from '@/lib/api';

type Row={kind:string;profile:string;cache:boolean;cold_ms:number;warm_p50_ms:number;warm_p95_ms:number;cpu_seconds:number;loads_per_second:number;memory_after:{rss:number;process_lifetime_peak_rss:number}|null;failure_rate:number};
export function QualityBenchPanel(){
 const resource=useApi<{available:boolean;input_unchanged:boolean;records:Row[]}>('/v1/quality-benchmarks');
 return <section className="card span-12"><div className="card-head"><h2>规则加载候选性能对照</h2><span className="card-sub">同进程复用 · 默认关闭</span></div>
 {!resource.data?.available?<p className="card-sub">尚无已验证的冻结输入对照，或正在读取。</p>:<><div className="table-wrap"><table><thead><tr><th>加载器 / 配置</th><th>缓存</th><th>首次加载</th><th>热 P50 / P95</th><th>CPU 秒</th><th>加载/秒</th><th>采样 RSS</th><th>身份不一致率</th></tr></thead><tbody>{resource.data.records.map((r,i)=><tr key={i}><td>{r.kind} / {r.profile}</td><td>{r.cache?'候选开启':'基线关闭'}</td><td>{msText(r.cold_ms)}</td><td>{msText(r.warm_p50_ms)} / {msText(r.warm_p95_ms)}</td><td>{r.cpu_seconds.toFixed(3)}</td><td>{r.loads_per_second.toFixed(2)}</td><td>{r.memory_after?bytesText(r.memory_after.rss):'—'}</td><td>{(100*r.failure_rate).toFixed(2)}%</td></tr>)}</tbody></table></div><p className="notice">首次加载指本进程第一次调用，不是清空系统磁盘缓存的冷启动。进程生命周期峰值内存与采样 RSS 分开保留于证据。该结果仅覆盖加载器，不证明一次性 Worker 或产品端到端提速；冷加载退化也保留，不据此默认启用缓存。</p></>}
 </section>;
}
