// Passes a public GitHub repository through to the page that asked for it, because GitHub does not let web pages
// download one directly. Nothing is stored, logged or changed, and no other address can be reached.
const PATH = /^\/repository\/([A-Za-z0-9][A-Za-z0-9-]{0,99})\/([A-Za-z0-9_.-]{1,100})$/;
const say = (status, text, headers) => new Response(text, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...headers } });

export default {
  async fetch(request) {
    const match = PATH.exec(new URL(request.url).pathname);
    if (!match || match[2] === '.' || match[2] === '..') return say(404, 'Not found');
    if (request.method !== 'GET') return say(405, 'Only GET works here');
    // For this site's own page only, so that it does not become a general download service.
    if (request.headers.get('Sec-Fetch-Site') !== 'same-origin') return say(403, 'This address only serves the scanner page');
    const answer = await fetch(`https://codeload.github.com/${match[1]}/${match[2]}/tar.gz/HEAD`, { headers: { 'User-Agent': 'quantum-preflight' }, signal: request.signal });
    if (!answer.ok) {
      await answer.body?.cancel();
      return say(answer.status === 404 ? 404 : 502, `GitHub answered ${answer.status}`, answer.status === 404 ? { 'X-Repository': 'missing' } : {});
    }
    return new Response(answer.body, { headers: { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'X-Repository': 'archive' } });
  },
};
