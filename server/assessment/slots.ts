import { TargetError, normalizeTarget } from '../net';

const hosts = new Set<string>();
let active = 0;
/** Shared by recon and crawl: reject work instead of accumulating an unbounded queue. */
export async function withScanSlot<T>(input: string, work: () => Promise<T>): Promise<T> {
    const host = normalizeTarget(input).hostname;
    if (active >= 2 || hosts.has(host)) throw new TargetError('Scanner busy. At most two scans and one scan per hostname can run at once; retry shortly.', 429);
    active++; hosts.add(host);
    try { return await work(); } finally { active--; hosts.delete(host); }
}


let activeAi=0;
/** Bound concurrent optional provider operations across all client addresses. */
export async function withAiSlot<T>(work:()=>Promise<T>):Promise<T>{
    if(activeAi>=2)throw new TargetError('AI service busy; retry later.',429);
    activeAi++;
    try{return await work();}finally{activeAi--;}
}
