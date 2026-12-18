import {readFile,writeFile,readdir} from 'node:fs/promises';
const notices=[];
for(const name of ['react','react-dom','scheduler','vite','rolldown']) {
  const location=new URL(`../node_modules/${name}/`,import.meta.url);
  const pkg=JSON.parse(await readFile(new URL('package.json',location),'utf8'));
  const licenseName=(await readdir(location)).find(file=>/^license(?:\..*)?$/i.test(file));
  if(!licenseName)throw new Error(`Missing license notice for ${name}`);
  const license=await readFile(new URL(licenseName,location),'utf8');
  notices.push(`${name} ${pkg.version}\n${'='.repeat(60)}\n${license}`);
}
await writeFile(new URL('../../backend/app/dashboard/THIRD_PARTY_NOTICES.txt',import.meta.url),notices.join('\n\n'));
