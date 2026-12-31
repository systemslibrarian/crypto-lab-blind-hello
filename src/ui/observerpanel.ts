/**
 * THE headline mechanism: one observer, one wire, and two ClientHellos. Both
 * packets are genuinely built (real serialization, real HPKE seal for the ECH
 * one); the observer genuinely parses the bytes it is shown and nothing else.
 * SNI is the visual focus, but ECH encrypts a private ClientHelloInner rather
 * than applying encryption to that field alone.
 */
import { plainClientHello, sealEch } from '../ech/ech';
import { observeClientHello, type ObserverReport } from '../ech/observer';
import { asciiStrings, chip, el, hexDump, legend, type HighlightSpan } from './dom';
import { pause } from './motion';
import { onLabInputChange, PRESET_HOSTS, SERVER_IP, setHostname, state } from './state';

function observedList(report: ObserverReport): HTMLElement {
  const ul = el('ul', { class: 'obs-list', role: 'list' });
  for (const item of report.items) {
    const li = el('li', { role: 'listitem' });
    li.append(
      el('span', { class: `vis vis-${item.visibility}`, 'aria-hidden': 'true' }, item.visibility === 'readable' ? '👁' : '⬚'),
      el('strong', {}, `${item.label}: `),
      el('span', {}, item.value),
      el('span', { class: 'vis-word' }, item.visibility === 'readable' ? ' — readable' : ' — opaque'),
    );
    ul.append(li);
  }
  return ul;
}

function stringsRow(wire: Uint8Array): HTMLElement {
  const found = asciiStrings(wire, 4);
  return el(
    'p',
    { class: 'strings-row' },
    el('strong', {}, 'Printable strings in this packet: '),
    el('code', {}, found.length ? found.join('  ') : '(none ≥ 4 chars)'),
  );
}

interface WireCardSpec {
  title: string;
  subtitle: string;
  wire: Uint8Array;
  report: ObserverReport;
  verdict: HTMLElement[];
}

/**
 * A card that reveals in steps as the observer "does its work": the packet
 * shell first, then the wire bytes, then the parsed observation, then the
 * verdict. Each step returns after its own pause so both cards can be
 * advanced in lockstep by the caller. Under reduced motion the pauses are
 * zero, so the whole card lands at once.
 */
function stagedWireCard(spec: WireCardSpec): { card: HTMLElement; steps: (() => Promise<void>)[] } {
  const { title, subtitle, wire, report, verdict } = spec;
  const highlights: HighlightSpan[] = [];
  if (report.sniValueSpan) {
    highlights.push({
      span: report.sniValueSpan,
      cls: report.echPresent ? 'hl-info' : 'hl-alarm',
      label: report.echPresent ? 'SNI (decoy public name, readable)' : 'SNI (your destination, readable)',
    });
  }
  if (report.echPayloadSpan) {
    highlights.push({ span: report.echPayloadSpan, cls: 'hl-ok', label: 'ECH payload (HPKE ciphertext, opaque)' });
  }

  const body = el('div', { class: 'wirecard-body' });
  const card = el('article', { class: 'wirecard' }, el('h4', {}, title), el('p', { class: 'note' }, subtitle), body);

  const steps: (() => Promise<void>)[] = [
    async () => {
      body.append(
        el('p', { class: 'step-status' }, el('span', { class: 'step-dot', 'aria-hidden': 'true' }, '▸'), ' Bytes on the wire'),
        hexDump(wire, highlights, `${title}: ClientHello bytes as the observer sees them`),
        legend(highlights),
      );
      await pause(650);
    },
    async () => {
      body.append(
        el('p', { class: 'step-status' }, el('span', { class: 'step-dot', 'aria-hidden': 'true' }, '▸'), ' What the observer read from those bytes'),
        stringsRow(wire),
        observedList(report),
      );
      await pause(650);
    },
    async () => {
      body.append(el('div', { class: 'verdicts reveal' }, ...verdict));
      await pause(250);
    },
  ];
  return { card, steps };
}

export function observerPanel(): HTMLElement {
  const panel = el('section', { class: 'panel', 'aria-labelledby': 'obs-h' });
  panel.append(
    el('h2', { id: 'obs-h' }, 'The observer panel — private inner, public outer'),
    el(
      'p',
      { class: 'panel-lede' },
      'Pick a destination and put both first packets on the wire: a plain TLS 1.3 ClientHello and one carrying ECH. ' +
        'The observer below parses only the bytes shown — same parser, two packets. Compare the server names and the presence of the ECH extension.',
    ),
    el(
      'p',
      { class: 'note' },
      'The packets are real (real serialization, real HPKE seal); the network around them is a modeled wire view — no traffic leaves this page.',
    ),
  );

  const select = el('select', { id: 'obs-host' });
  for (const h of PRESET_HOSTS) select.append(el('option', { value: h }, h));
  select.append(el('option', { value: '__custom' }, 'custom hostname…'));
  const custom = el('input', {
    type: 'text',
    id: 'obs-custom',
    'aria-label': 'Custom destination hostname',
    placeholder: 'my-private-site.example',
    hidden: true,
  });
  function updateDestination(): void {
    const isCustom = select.value === '__custom';
    custom.hidden = !isCustom;
    const host = isCustom ? custom.value.trim() : select.value;
    if (!host) {
      retire(emptyPrompt);
      return;
    }
    setHostname(host);
    if (!running) runBtn.disabled = false;
    if (narrator.textContent === emptyPrompt) narrator.textContent = 'Ready to send both ClientHellos.';
  }
  select.addEventListener('change', updateDestination);
  custom.addEventListener('input', updateDestination);

  const runBtn = el('button', { class: 'btn btn-primary', type: 'button' }, 'Send both ClientHellos');
  const controls = el(
    'div',
    { class: 'controls' },
    el('span', { class: 'ctl' }, el('label', { for: 'obs-host' }, 'Destination you intend to reach'), select),
    el('span', { class: 'ctl' }, custom),
    runBtn,
  );
  panel.append(controls);

  const narrator = el('p', { class: 'obs-narrator', role: 'status', 'aria-live': 'polite' });
  const results = el('div', { class: 'wire-grid' });
  panel.append(narrator, results);

  const emptyPrompt = 'Enter a custom destination before sending either ClientHello.';
  let generation = 0;
  let running = false;
  async function run(): Promise<void> {
    const thisRun = ++generation;
    running = true;
    runBtn.disabled = true;
    narrator.textContent = 'Building both ClientHellos and sealing the ECH one…';
    results.replaceChildren();
    try {
      const host = state.hostname;
      const plainWire = plainClientHello(host);
      const sealed = await sealEch({ innerServerName: host, config: state.server.config });
      if (thisRun !== generation) return;
      const plainReport = observeClientHello(plainWire, { ip: SERVER_IP, port: 443 });
      const echReport = observeClientHello(sealed.wire, { ip: SERVER_IP, port: 443 });

      // Verdicts are computed from the observer's own output, not asserted:
      // EXPOSED iff the name the observer read equals the true destination.
      const plainExposed = plainReport.sniVisible === host;
      const echExposed = echReport.sniVisible === host;

      const plain = stagedWireCard({
        title: 'WITHOUT ECH',
        subtitle:
          'TLS 1.3 will encrypt the certificate and everything after the handshake — but this first packet names your destination in cleartext.',
        wire: plainWire,
        report: plainReport,
        verdict: [
          chip('fact', 'TLS 1.3 crypto:', 'the ClientHello is sent before the server and client establish their handshake traffic keys'),
          plainExposed
            ? chip('alarm', 'Privacy verdict:', `observer read your destination “${plainReport.sniVisible}” — EXPOSED`)
            : chip('ok', 'Privacy verdict:', 'destination not present in this packet'),
        ],
      });
      const ech = stagedWireCard({
        title: 'WITH ECH',
        subtitle:
          'Same ClientHello shape. The SNI now carries the provider’s decoy public name; your real destination rides inside the HPKE ciphertext.',
        wire: sealed.wire,
        report: echReport,
        verdict: [
          chip('fact', 'HPKE seal:', `real RFC 9180 Base-mode encryption to the server’s key (payload ${sealed.payload.length} B)`),
          echExposed
            ? chip('alarm', 'Privacy verdict:', 'observer read your destination — EXPOSED')
            : chip('ok', 'Privacy verdict:', `observer read only “${echReport.sniVisible}” — your destination stayed inside the ciphertext`),
          chip('warn', 'One condition:', 'this holds only if the ECHConfig reached you without a plaintext lookup (encrypted DNS, preconfiguration, or another authenticated channel) — see “The bootstrap problem” below'),
        ],
      });

      results.append(plain.card, ech.card);

      // Advance both cards in lockstep so the learner watches the SAME observer
      // do the SAME work to two packets and sees the server-name symptom of the
      // larger private-inner/public-outer construction.
      const narration = [
        'Both packets are on the wire. Reading the raw bytes…',
        'The observer parses each packet — watch the SNI field.',
        'Verdicts, computed from what the observer actually read:',
      ];
      for (let i = 0; i < plain.steps.length; i++) {
        narrator.textContent = narration[i];
        await Promise.all([plain.steps[i](), ech.steps[i]()]);
        if (thisRun !== generation) return;
      }
      narrator.textContent = 'The plain ClientHello names the destination. Compare it with the public name in the ECH outer ClientHello.';
    } catch (e) {
      if (thisRun === generation) narrator.textContent = `Failed: ${(e as Error).message}`;
    } finally {
      if (thisRun === generation) {
        running = false;
        runBtn.disabled = false;
      }
    }
  }

  // A privacy verdict names the destination it was computed for. Change the
  // destination and that verdict is about a hostname you are no longer sending,
  // so it is retired rather than left under the new selection.
  function retire(message: string): void {
    generation++;
    running = false;
    results.replaceChildren();
    const empty = select.value === '__custom' && !custom.value.trim();
    runBtn.disabled = empty;
    narrator.textContent = message;
  }
  onLabInputChange(() => {
    if (!running && !results.firstChild && !narrator.textContent) return;
    retire('Inputs changed. The previous results have been retired. Send both ClientHellos again.');
  });

  runBtn.addEventListener('click', () => void run());
  return panel;
}
