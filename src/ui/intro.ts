/** Plain-language on-ramp + progressive-disclosure jargon scaffold. */
import { el } from './dom';
import { LABS } from './links';

export function introPanel(): HTMLElement {
  const panel = el('section', { class: 'panel', 'aria-labelledby': 'intro-h' });
  panel.append(
    el('h2', { id: 'intro-h' }, 'What is this?'),
    el(
      'p',
      { class: 'panel-lede' },
      'When your browser opens a secure connection, TLS 1.3 encrypts nearly everything — the server’s certificate, every page, every byte after the handshake. ' +
        'Without ECH, the initial ClientHello usually carries the destination hostname in a visible field called SNI. ' +
        'Anyone on the path — a coffee-shop router, an ISP, a national firewall — reads your destination without breaking any cryptography at all. ' +
        'Encrypted Client Hello (ECH) seals a private ClientHelloInner containing the hostname and other sensitive parameters. The public ClientHelloOuter stays visible. Follow the SNI field to see which name an observer can read.',
    ),
    el(
      'details',
      { class: 'expert' },
      el('summary', {}, 'The four words you need'),
      el(
        'ul',
        { role: 'list' },
        el('li', { role: 'listitem' }, el('strong', {}, 'SNI'), ' — Server Name Indication: the hostname field in the first TLS packet, there so one IP address can host many sites.'),
        el(
          'li',
          { role: 'listitem' },
          el('strong', {}, 'HPKE'),
          ' — Hybrid Public Key Encryption (RFC 9180) seals the private ClientHelloInner to the server’s public key. This demo uses the ',
          el('a', { href: LABS.hpkeEnvelope }, 'HPKE Envelope implementation'),
          ' to show that step. In the full TLS handshake, the client also checks a transcript-derived signal from the server to confirm ECH acceptance (',
          el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.4' }, 'RFC 9849 §6.1.4'),
          '). The demo stops short of that handshake check.',
        ),
        el('li', { role: 'listitem' }, el('strong', {}, 'ECHConfig'), ' — the server’s public handout (HPKE key, a decoy “public name”), published in DNS, that lets clients encrypt to it.'),
        el('li', { role: 'listitem' }, el('strong', {}, 'AAD'), ' — additional authenticated data: bytes an AEAD cipher doesn’t encrypt but does bind; change them and decryption fails.'),
      ),
    ),
  );
  return panel;
}
