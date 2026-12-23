import './styles.css';
import { introPanel } from './ui/intro';
import { observerPanel } from './ui/observerpanel';
import { innerOuterPanel } from './ui/innerouter';
import { dnsPanel } from './ui/dnspanel';
import { breakItPanel } from './ui/breakit';
import { trustPanel } from './ui/trustpanel';
import { greasePanel } from './ui/grease';
import { deploymentPanel } from './ui/deployment';

const app = document.getElementById('app');
if (!app) throw new Error('#app mount point missing');

// Each exhibit gets the id its link in the exhibit strip (index.html) points to, in the README's order.
const withId = (panel: HTMLElement, id: string): HTMLElement => {
  panel.id = id;
  return panel;
};

const main = document.createElement('main');
main.className = 'lab-main';
main.append(
  introPanel(),
  withId(observerPanel(), 'observer'),
  withId(innerOuterPanel(), 'inner-outer'),
  withId(dnsPanel(), 'bootstrap'),
  withId(breakItPanel(), 'break-it'),
  withId(trustPanel(), 'whose-key'),
  withId(greasePanel(), 'grease'),
  withId(deploymentPanel(), 'deployment'),
);
app.append(main);

// The exhibit strip: a link to every exhibit. The panels did not exist when the browser read a link such as
// #bootstrap, so go to the panel now; and mark the link of the exhibit being read.
const stripLinks = [...document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item')];
const stripTargets = stripLinks.map((link) => document.getElementById(link.hash.slice(1)));
stripTargets.find((target) => target && `#${target.id}` === location.hash)?.scrollIntoView({ block: 'start' });
const markCurrent = (): void => {
  // An exhibit is current from the moment its top reaches the line just under the sticky top bar. Above the first
  // exhibit, where the strip itself is in view, the mark stays on the exhibit that was read last.
  let current = -1;
  stripTargets.forEach((target, i) => {
    if (target && target.getBoundingClientRect().top <= 100) current = i;
  });
  if (current < 0) return;
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
};
markCurrent();
window.addEventListener('scroll', markCurrent, { passive: true });
