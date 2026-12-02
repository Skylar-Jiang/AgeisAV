'use client';
import { useState } from 'react';
import { api } from '@/lib/api';
import { useApi } from '@/lib/use-api';
import { Chip, ErrorBar } from './shell';

type Detail={sha256:string;id:string;label:string;outcome:string;status:string;error:string|null};
type Metric={counts:Record<string,number>;evaluated_labelled:number;total_labelled:number;labelled_coverage:number|null;precision:number|null;recall:number|null;f1:number|null;fpr:number|null;fnr:number|null;details:Detail[]};
type Audit={id:string;title:string;run:{unique_nonfixture_confirmation:number;fixture_rows:number;completed_unique_by_declared_source:Record<string,number>;metrics:Record<string,Metric>;yara_origin_unique_hit_files:Record<string,number>;completed_elapsed_ms:{p50:number|null;p95:number|null}};comparison?:{origin_metrics_comparable?:boolean;transition_counts:Record<string,number>;changed_outcomes:{sha256:string;label:string;before:string;after:string}[];engine_changes:Record<string,unknown[]>}};
type Listing={reports:{id:string;title:string;unique_confirmation:number;has_comparison:boolean}[];invalid_records:number;persistent:boolean};
const pct=(v:number|null|undefined)=>v==null?'—':(100*v).toFixed(2)+'%';
const labels:Record<string,string>={product:'产品策略',sha256:'SHA-256',fuzzy:'模糊哈希',yara_x:'全部 YARA',clamav:'ClamAV',lightgbm:'LightGBM',public_yara:'公开 YARA',course_yara:'课程 YARA',report_candidate_yara:'报告候选 YARA'};

export function EvaluationPanel(){
 const list=useApi<Listing>('/v1/evaluations');
 const [report,setReport]=useState<Audit|null>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const [engine,setEngine]=useState('product'),[outcome,setOutcome]=useState('all');
 async function open(id:string){setError('');try{setReport(await api<Audit>('/v1/evaluations/'+id));}catch(e){setError(e instanceof Error?e.message:'读取失败');}}
 async function importing(file:File|undefined){
  if(!file)return;setError('');if(file.size>8*1024**2){setError('证据包上限 8 MiB；不上传 PE 样本。');return;}setBusy(true);
  try{setReport(await api<Audit>('/v1/evaluations/import',{method:'POST',headers:{'Content-Type':'application/json'},body:await file.text()}));list.reload();}
  catch(e){setError(e instanceof Error?e.message:'证据审核失败');}finally{setBusy(false);}
 }
 const details=(report?.run.metrics[engine]?.details??[]).filter(r=>outcome==='all'||r.outcome===outcome);
 return <section className="card span-12" data-tint="amber">
  <div className="card-head"><h2>离线评测证据审核</h2><Chip tone="info">{list.data?.persistent?'私有持久化':'当前会话'}</Chip></div>
  <p className="notice">只导入冻结清单、协议与逐文件结果。内部一致性校验不认证标签真实性或数据独立性；合成夹具不计入真实确认集，运行记录不冒充准确率。</p>
  <label>导入评测 JSON <input aria-label="离线评测证据包" type="file" accept=".json,application/json" disabled={busy} onChange={e=>void importing(e.target.files?.[0])}/></label>{busy&&<p>正在审核…</p>}
  {error&&<ErrorBar message={error} onRetry={()=>setError('')}/>}
  {list.status==='error'&&<ErrorBar message={list.error} onRetry={list.reload}/>}
  {list.status==='loading'?<p>正在读取评测记录…</p>:list.status==='unauthorized'?<p>请连接本地服务后刷新。</p>:!list.data?.reports.length?<p className="card-sub">尚无导入的评测证据，检出率、误报率和漏报率保持未验证。</p>:<div className="top-actions">{list.data.reports.map(r=><button className="btn" key={r.id} onClick={()=>void open(r.id)}>{r.title} · {r.unique_confirmation} 个确认身份{r.has_comparison?' · 含基线':''}</button>)}</div>}
  {!!list.data?.invalid_records&&<p>{list.data.invalid_records} 份存储记录未通过校验，已排除。</p>}
  {report&&<>
   <div className="card-head" style={{marginTop:20}}><h3>{report.title}</h3><a className="btn" href={'/v1/evaluations/'+report.id+'/export'} download>导出审核 JSON</a><a className="btn" href={'/v1/evaluations/'+report.id+'/errors.csv'} download>导出错误 CSV</a></div>
   <p>唯一非夹具确认身份 {report.run.unique_nonfixture_confirmation}；已完成的声明来源：{Object.entries(report.run.completed_unique_by_declared_source).map(([k,v])=>`${k} ${v}`).join('，')||'无'}；排除夹具行 {report.run.fixture_rows}。</p>
   <div className="table-wrap"><table><thead><tr><th>检测层</th><th>TP / FP / TN / FN</th><th>弃权 恶意 / 良性</th><th>有效覆盖</th><th>Precision / Recall / F1</th><th>FPR / FNR</th></tr></thead><tbody>{Object.entries(report.run.metrics).map(([k,m])=><tr key={k}><td>{labels[k]??k}</td><td>{['tp','fp','tn','fn'].map(x=>m.counts[x]).join(' / ')}</td><td>{m.counts.abstain_malicious} / {m.counts.abstain_benign}</td><td>{m.evaluated_labelled}/{m.total_labelled} · {pct(m.labelled_coverage)}</td><td>{pct(m.precision)} / {pct(m.recall)} / {pct(m.f1)}</td><td>{pct(m.fpr)} / {pct(m.fnr)}</td></tr>)}</tbody></table></div>
   <p className="notice">零分母显示 —；弃权不计阴性。协议未明确记录启用来源时，该来源独立指标弃权。</p>
   <p>YARA 来源唯一命中文件：{Object.entries(report.run.yara_origin_unique_hit_files).map(([k,v])=>`${k} ${v}`).join('，')||'无'}。</p>
   <div className="card-head"><h3>误报、漏报与弃权详情</h3><select aria-label="评测详情引擎" value={engine} onChange={e=>setEngine(e.target.value)}>{Object.keys(report.run.metrics).map(k=><option key={k} value={k}>{labels[k]??k}</option>)}</select><select aria-label="评测结果筛选" value={outcome} onChange={e=>setOutcome(e.target.value)}>{[['all','全部错误与弃权'],['fp','误报 FP'],['fn','漏报 FN'],['abstain_benign','良性弃权'],['abstain_malicious','恶意弃权'],['unknown_label','标签未知']].map(([v,t])=><option value={v} key={v}>{t}</option>)}</select></div>
   <div className="table-wrap"><table><thead><tr><th>ID / SHA-256</th><th>标签</th><th>结果 / 状态</th><th>原因</th></tr></thead><tbody>{details.slice(0,100).map(r=><tr key={r.sha256}><td>{r.id}<div className="mono" style={{overflowWrap:'anywhere'}}>{r.sha256}</div></td><td>{r.label}</td><td>{r.outcome} / {r.status}</td><td>{r.error??'详见导出中的引擎状态和证据'}</td></tr>)}</tbody></table></div><p>当前筛选 {details.length} 条，页面最多显示 100 条，完整详情可导出。</p>
   <h3>逐文件基线对照</h3>{report.comparison?.origin_metrics_comparable===false&&<p className="notice">两轮的规则来源启用声明不一致或缺失，来源层的弃权变化不表示检测能力提升。</p>}{report.comparison?<><p>{Object.entries(report.comparison.transition_counts).map(([k,v])=>`${k}: ${v}`).join('；')||'产品告警状态无变化'}；引擎变化：{Object.entries(report.comparison.engine_changes).map(([k,v])=>`${labels[k]??k} ${v.length}`).join('，')}。</p><div className="table-wrap"><table><thead><tr><th>SHA-256</th><th>标签</th><th>基线 → 候选</th></tr></thead><tbody>{report.comparison.changed_outcomes.slice(0,100).map(r=><tr key={r.sha256}><td className="mono">{r.sha256}</td><td>{r.label}</td><td>{r.before} → {r.after}</td></tr>)}</tbody></table></div></>:<p>尚未导入相同冻结输入的基线。</p>}
   <p className="notice">记录时延 P50/P95：{report.run.completed_elapsed_ms.p50?.toFixed(1)??'—'} / {report.run.completed_elapsed_ms.p95?.toFixed(1)??'—'} ms。这里只描述输入记录，不构成控制硬件、引擎可用性和冷／热状态后的加速证明。</p>
  </>}
 </section>;
}
