// Alerts to a team's chat. Only Slack and Discord webhook URLs are accepted, so this can never be
// pointed at an arbitrary host.
const ALLOWED = /^https:\/\/(hooks\.slack\.com\/services\/|discord(app)?\.com\/api\/webhooks\/)[A-Za-z0-9/_-]+$/;

export function validWebhook(url: unknown): url is string {
  return typeof url === 'string' && url.length < 300 && ALLOWED.test(url);
}

export async function notify(url: string, text: string): Promise<boolean> {
  if (!validWebhook(url)) return false;
  const discord = /discord/.test(new URL(url).hostname);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(
        discord ? { content: text.slice(0, 1900), allowed_mentions: { parse: [] } } : { text: text.slice(0, 3000) },
      ),
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      console.error(`webhook returned ${res.status}`);
      return false;
    }
    return true;
  } catch (e) {
    console.error('webhook failed:', (e as Error).message);
    return false;
  }
}
