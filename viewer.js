// The fragment never goes in a request. Only authenticated ciphertext is opened.
const token = () => location.hash.slice(1).split('.')[0];
const access = token();
window.addEventListener('hashchange', () => { if (token() !== access) location.reload(); });
const status = (title, detail, retry = false) => {
  const label = document.querySelector('section[role=status]');
  if (!label) return;
  label.querySelector('h1').textContent = title;
  label.querySelector('p').textContent = detail;
  const button = label.querySelector('button');
  button.hidden = !retry;
  button.onclick = () => location.reload();
};
async function start() {
  if (!access) return;
  if (!/^[A-Za-z0-9_-]{43}$/.test(access)) {
    status('링크를 확인해 주세요', '공유받은 주소를 처음부터 끝까지 복사해 다시 열어 주세요.');
    return;
  }
  if (!globalThis.crypto?.subtle) {
    status('브라우저에서 열어 주세요', '전체 링크를 복사해 최신 버전의 Chrome, Safari 또는 Edge에서 열어 주세요.');
    return;
  }
  status('자료를 여는 중입니다', '이 브라우저에서 공유 링크를 확인하고 있어요.');
  const secret = Uint8Array.from(atob(access.replaceAll('-','+').replaceAll('_','/')+'='), c => c.charCodeAt(0));
  if (btoa(String.fromCharCode(...secret)).replaceAll('+','-').replaceAll('/','_').slice(0,-1) !== access)
    throw new DOMException('Invalid link', 'OperationError');
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  secret.fill(0);
  const load = async id => {
    if (!/^(entry|[0-9a-f]{32})$/.test(id)) throw new Error('Invalid resource');
    const url = new URL('./'+id+'.bin', import.meta.url);
    const response = await fetch(url, {cache:id==='entry'?'no-cache':'default', referrerPolicy:'no-referrer', credentials:'omit', redirect:'error'});
    if (!response.ok) throw new Error('Unavailable');
    const raw = new Uint8Array(await response.arrayBuffer());
    return new Uint8Array(await crypto.subtle.decrypt({
      name:'AES-GCM', tagLength:128, iv:raw.subarray(0,12),
      additionalData:new TextEncoder().encode('view-v1/'+id)
    },key,raw.subarray(12)));
  };
  const moduleURL = URL.createObjectURL(new Blob([await load('entry')],{type:'text/javascript'}));
  try {
    const module = await import(moduleURL);
    await module.default(load,access);
  } finally { URL.revokeObjectURL(moduleURL); }
}
start().catch(error => {
  if(error.name==='OperationError') status('링크를 확인해 주세요','공유받은 주소가 맞는지 확인하거나 새 링크를 요청해 주세요.');
  else status('자료를 불러오지 못했어요','인터넷 연결을 확인한 뒤 다시 시도해 주세요.',true);
});
