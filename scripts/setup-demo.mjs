import { createInterface } from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { existsSync, writeFileSync } from 'node:fs';

const target = new URL('../examples/nextjs/.env.local', import.meta.url);
const rl = createInterface({ input, output });

const canaryDomain = (await rl.question('Canary domain [canary.behavent.io]: ')).trim() || 'canary.behavent.io';
const diagEndpoint = (await rl.question('Diag endpoint [https://diag.behavent.io/v1/ping]: ')).trim() || 'https://diag.behavent.io/v1/ping';
const connectivityUrls = (await rl.question('Connectivity URLs (comma-separated, optional): ')).trim();
const mode = ((await rl.question('Default mode safe|deep [safe]: ')).trim() || 'safe').toLowerCase() === 'deep' ? 'deep' : 'safe';
const allowWebrtc = ((await rl.question('Allow WebRTC by default? true|false [false]: ')).trim() || 'false').toLowerCase() === 'true';
const allowThirdParty = ((await rl.question('Allow third-party connectivity URLs by default? true|false [false]: ')).trim() || 'false').toLowerCase() === 'true';
const dualPathEnabled = ((await rl.question('Enable dual-path integrity probe by default? true|false [true]: ')).trim() || 'true').toLowerCase() !== 'false';
const dualPathVariants = (await rl.question('Dual-path variants (comma-separated A,B,C) [A,B]: ')).trim() || 'A,B';

if (existsSync(target)) {
  const overwrite = (await rl.question('.env.local exists. Overwrite? (y/N): ')).trim().toLowerCase();
  if (overwrite !== 'y') {
    console.log('Aborted without changes.');
    rl.close();
    process.exit(0);
  }
}

const lines = [
  `NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN=${canaryDomain}`,
  `NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT=${diagEndpoint}`,
  `NEXT_PUBLIC_EDGECHK_CONNECTIVITY_URLS=${connectivityUrls || diagEndpoint}`,
  `NEXT_PUBLIC_EDGECHK_MODE=${mode}`,
  `NEXT_PUBLIC_EDGECHK_ALLOW_WEBRTC=${allowWebrtc}`,
  `NEXT_PUBLIC_EDGECHK_ALLOW_THIRD_PARTY=${allowThirdParty}`,
  `NEXT_PUBLIC_EDGECHK_DUALPATH_ENABLED=${dualPathEnabled}`,
  `NEXT_PUBLIC_EDGECHK_DUALPATH_VARIANTS=${dualPathVariants}`
];

writeFileSync(target, `${lines.join('\n')}\n`, 'utf8');
rl.close();
console.log('Wrote examples/nextjs/.env.local');
console.log('Next steps: cd examples/nextjs && pnpm dev');
