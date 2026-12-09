// Final frontend layer shared by local, desktop CI and Docker builds.
import {spawnSync} from 'node:child_process';
import {resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {routingHandoffApplied} from './prepare-routing-handoff.mjs';
const patch=resolve(dirname(fileURLToPath(import.meta.url)),'../../patches/doona-lemonvpn-runtime-hardening.patch');
const git=(directory,args)=>spawnSync('git',['apply',...args,patch],{cwd:directory,encoding:'utf8'});
export const runtimeHardeningApplied=directory=>routingHandoffApplied(directory)||git(directory,['--reverse','--check']).status===0;
export function prepareRuntimeHardening(directory){
  if(runtimeHardeningApplied(directory))return;
  const check=git(directory,['--check']);
  if(check.error||check.status!==0)throw new Error(`Cannot apply runtime frontend fixes.\n${check.stderr??''}`);
  const applied=git(directory,['--whitespace=nowarn']);
  if(applied.error||applied.status!==0)throw new Error('Runtime frontend fixes could not be applied');
}
