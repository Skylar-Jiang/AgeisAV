'use client';
import { useEffect, useRef, useState } from 'react';
import { api, ApiError, ScanTask, terminal } from './api';

/** Full reports for the given task summaries; only tasks whose progress changed are fetched again. */
export function useTaskDetails(summaries: ScanTask[]) {
  const [details, setDetails] = useState<Record<string, ScanTask>>({});
  const loaded = useRef<Record<string, { stamp: string; task: ScanTask }>>({});
  const key = summaries.map(task => `${task.id}:${task.status}:${task.finished}`).join(',');
  useEffect(() => {
    const controller = new AbortController();
    const wanted = (key ? key.split(',') : []).map(stamp => ({ stamp, id: stamp.split(':')[0] }));
    const stale = wanted.filter(({ id, stamp }) => loaded.current[id]?.stamp !== stamp);
    Promise.allSettled(stale.map(({ id }) => api<ScanTask>(`/v1/tasks/${id}`, { signal: controller.signal }))).then(results => {
      if (controller.signal.aborted) return;
      const next: typeof loaded.current = {};
      for (const { id } of wanted) if (loaded.current[id]) next[id] = loaded.current[id];
      results.forEach((result, index) => { if (result.status === 'fulfilled') next[stale[index].id] = { stamp: stale[index].stamp, task: result.value }; });
      loaded.current = next;
      setDetails(Object.fromEntries(Object.entries(next).map(([id, item]) => [id, item.task])));
    });
    return () => controller.abort();
  }, [key]);
  return details;
}

export function useApi<T>(path: string | null, poll: number | false = false) {
  const [data, setData] = useState<T | null>(null);
  const [status, setStatus] = useState<'loading' | 'ready' | 'error' | 'unauthorized'>('loading');
  const [error, setError] = useState('');
  const [errorStatus, setErrorStatus] = useState(0);
  const [owner, setOwner] = useState<string | null>(null);
  const [epoch, setEpoch] = useState(0);
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    setOwner(path); setData(null); setStatus('loading'); setError(''); setErrorStatus(0);
    async function load() {
      if (controller.signal.aborted) return;
      if (document.hidden && poll) { timer = setTimeout(load, 1000); return; }
      try {
        const value = await api<T>(path!, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setData(value); setStatus('ready'); setError('');
        if (poll && !terminal((value as { status?: string }).status)) timer = setTimeout(load, poll);
      } catch (failure) {
        if (controller.signal.aborted) return;
        setStatus(failure instanceof ApiError && failure.status === 401 ? 'unauthorized' : 'error');
        setErrorStatus(failure instanceof ApiError ? failure.status : 0);
        setError(failure instanceof Error ? failure.message : '请求失败');
      }
    }
    void load();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [path, poll, epoch]);
  return { data: owner === path ? data : null, status: owner === path ? status : 'loading',
    error: owner === path ? error : '', errorStatus: owner === path ? errorStatus : 0,
    reload: () => setEpoch(value => value + 1) };
}
