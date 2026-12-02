// Sign-in with an Ethereum wallet (EIP-4361). A session proves control of one address; what that
// address may see is decided per Safe, by whether it is one of the Safe's owners.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { verifyMessage } from 'viem';
import { parseSiweMessage } from 'viem/siwe';
import type { Address, Hex } from '../policy/types.js';
import type { Db } from './db.js';

const COOKIE = 'cosigner_session';
const SESSION_DAYS = 7;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export type Who = { kind: 'admin' } | { kind: 'owner'; address: Address } | null;

export class Auth {
  constructor(
    private db: Db,
    private adminToken: string,
    /** The origin the dashboard is served from, e.g. https://cosigner.example. */
    private origin: URL,
  ) {}

  async nonce(): Promise<string> {
    const nonce = randomBytes(16).toString('hex');
    await this.db.query(`insert into login_nonces (nonce, expires_at) values ($1, now() + interval '10 minutes')`, [nonce]);
    await this.db.query('delete from login_nonces where expires_at < now()');
    return nonce;
  }

  /** Verifies a signed sign-in message and returns the cookie to set. */
  async login(message: unknown, signature: unknown): Promise<{ address: Address; cookie: string }> {
    if (typeof message !== 'string' || typeof signature !== 'string' || message.length > 2000) throw new Error('bad request');
    const m = parseSiweMessage(message);
    if (!m.address || !m.nonce || !m.domain || !m.uri) throw new Error('not a sign-in message');
    if (m.domain !== this.origin.host) throw new Error('sign-in message is for a different site');
    if (new URL(m.uri).origin !== this.origin.origin) throw new Error('sign-in message is for a different site');
    if (m.expirationTime && m.expirationTime.getTime() < Date.now()) throw new Error('sign-in message expired');
    if (m.issuedAt && Math.abs(m.issuedAt.getTime() - Date.now()) > 15 * 60_000) throw new Error('sign-in message is stale');
    // The nonce is single-use: deleting it is what admits the login.
    const used = await this.db.query('delete from login_nonces where nonce = $1 and expires_at > now()', [m.nonce]);
    if (used.rowCount !== 1) throw new Error('sign-in nonce is unknown or was already used');
    const ok = await verifyMessage({ address: m.address, message, signature: signature as Hex }).catch(() => false);
    if (!ok) throw new Error('signature does not match');

    const token = randomBytes(32).toString('base64url');
    const address = m.address.toLowerCase() as Address;
    await this.db.query(`insert into sessions (token_hash, address, expires_at) values ($1, $2, now() + interval '${SESSION_DAYS} days')`, [
      sha(token),
      address,
    ]);
    await this.db.query('delete from sessions where expires_at < now()');
    return { address, cookie: this.cookie(token, SESSION_DAYS * 86400) };
  }

  async logout(req: IncomingMessage): Promise<string> {
    const token = this.token(req);
    if (token) await this.db.query('delete from sessions where token_hash = $1', [sha(token)]);
    return this.cookie('', 0);
  }

  async who(req: IncomingMessage): Promise<Who> {
    const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '');
    if (bearer) {
      const a = Buffer.from(bearer);
      const b = Buffer.from(this.adminToken);
      return a.length === b.length && timingSafeEqual(a, b) ? { kind: 'admin' } : null;
    }
    const token = this.token(req);
    if (!token) return null;
    const { rows } = await this.db.query('select address from sessions where token_hash = $1 and expires_at > now()', [sha(token)]);
    return rows[0] ? { kind: 'owner', address: rows[0].address } : null;
  }

  /** Cookie-authenticated writes must come from our own pages. */
  sameOrigin(req: IncomingMessage): boolean {
    const origin = req.headers.origin;
    return origin === undefined || origin === this.origin.origin;
  }

  private token(req: IncomingMessage): string | null {
    const m = (req.headers.cookie ?? '').match(new RegExp(`(?:^|; )${COOKIE}=([A-Za-z0-9_-]{20,})`));
    return m ? m[1]! : null;
  }

  private cookie(value: string, maxAge: number): string {
    const secure = this.origin.protocol === 'https:' ? '; Secure' : '';
    return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
  }
}
