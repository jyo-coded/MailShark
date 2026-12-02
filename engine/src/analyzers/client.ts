// Sending client: which program, browser and operating system composed the message, read from the
// headers that clients and webmail providers add (User-Agent, X-Mailer, X-MimeOLE, toolkit headers),
// plus whether it was submitted through Tor.
//
// Everything here is self-reported by the sender's software except the Tor check on the submitting
// client IP, which compares an address recorded by the sender's provider with the Tor exit list.
// Headers can be forged or stripped, and most webmail providers strip the browser entirely, so
// "unknown" is the common, normal outcome.
import type { Evidence, Finding, HeaderEntry, IntelProvider, OriginatingInfo, SenderClient } from '../types';

const HEADERS = ['user-agent', 'x-mailer', 'x-mimeole', 'x-newsreader', 'x-sender-software', 'x-originating-client', 'x-client-useragent'];

interface Rule {
  re: RegExp;
  name: string;
}

const APPS: (Rule & { kind: SenderClient['appKind'] })[] = [
  { re: /gophish/i, name: 'GoPhish', kind: 'phishing-toolkit' },
  { re: /king ?phisher/i, name: 'King Phisher', kind: 'phishing-toolkit' },
  { re: /evilginx/i, name: 'Evilginx', kind: 'phishing-toolkit' },
  { re: /social[- ]engineer(ing)? toolkit|\bSET\b v?\d/i, name: 'Social-Engineer Toolkit', kind: 'phishing-toolkit' },
  { re: /\bswaks\b/i, name: 'Swaks', kind: 'script' },
  { re: /sendemail/i, name: 'sendEmail', kind: 'script' },
  { re: /phpmailer/i, name: 'PHPMailer', kind: 'script' },
  { re: /python|smtplib/i, name: 'Python script', kind: 'script' },
  { re: /\bcurl\//i, name: 'curl', kind: 'script' },
  { re: /powershell/i, name: 'PowerShell', kind: 'script' },
  { re: /nodemailer/i, name: 'Nodemailer', kind: 'script' },
  { re: /headlesschrome|phantomjs|puppeteer|playwright|selenium/i, name: 'Headless browser', kind: 'script' },
  { re: /gammadyne|sendblaster|atomic mail|turbo-?mailer|ultimate mailer|mass ?mailer|supermailer|leaf ?php/i, name: 'Mass-mailing tool', kind: 'bulk-mailer' },
  { re: /thunderbird/i, name: 'Thunderbird', kind: 'mail-client' },
  { re: /microsoft outlook|outlook-ios|outlook-android|microsoft office outlook/i, name: 'Microsoft Outlook', kind: 'mail-client' },
  { re: /apple mail|iphone mail|ipad mail/i, name: 'Apple Mail', kind: 'mail-client' },
  { re: /evolution/i, name: 'Evolution', kind: 'mail-client' },
  { re: /mutt\b|neomutt/i, name: 'Mutt', kind: 'mail-client' },
  { re: /claws mail|sylpheed|kmail|geary|mailspring|em client|the bat!|postbox|airmail|spark/i, name: 'Desktop mail client', kind: 'mail-client' },
  { re: /roundcube|squirrelmail|horde|rainloop|snappymail|zimbra|open-xchange/i, name: 'Webmail', kind: 'webmail' },
  { re: /mozilla|chrome|safari|edg\//i, name: 'Web browser', kind: 'browser' },
];

const BROWSERS: Rule[] = [
  { re: /edg(e|a|ios)?\/[\d.]+/i, name: 'Microsoft Edge' },
  { re: /opr\/|opera/i, name: 'Opera' },
  { re: /yabrowser/i, name: 'Yandex Browser' },
  { re: /samsungbrowser/i, name: 'Samsung Internet' },
  { re: /headlesschrome/i, name: 'Headless Chrome' },
  { re: /chrome\/|crios\//i, name: 'Chrome' },
  { re: /firefox\/|fxios\//i, name: 'Firefox' },
  { re: /version\/[\d.]+.*safari/i, name: 'Safari' },
  { re: /msie |trident\//i, name: 'Internet Explorer' },
];

/** Operating systems: `risk` marks offensive-security and anonymity distributions. */
const OSES: (Rule & { risk?: SenderClient['osRisk'] })[] = [
  { re: /kali/i, name: 'Kali Linux', risk: 'offensive' },
  { re: /parrot/i, name: 'Parrot OS', risk: 'offensive' },
  { re: /blackarch/i, name: 'BlackArch Linux', risk: 'offensive' },
  { re: /pentoo/i, name: 'Pentoo', risk: 'offensive' },
  { re: /\btails\b/i, name: 'Tails', risk: 'anonymity' },
  { re: /whonix/i, name: 'Whonix', risk: 'anonymity' },
  { re: /qubes/i, name: 'Qubes OS', risk: 'anonymity' },
  { re: /windows nt 5\.[12]|windows xp/i, name: 'Windows XP', risk: 'end-of-life' },
  { re: /windows nt 6\.0/i, name: 'Windows Vista', risk: 'end-of-life' },
  { re: /windows nt 6\.1|windows 7/i, name: 'Windows 7', risk: 'end-of-life' },
  { re: /windows nt 6\.[23]/i, name: 'Windows 8', risk: 'end-of-life' },
  { re: /windows nt 10|windows 1[01]/i, name: 'Windows 10/11' },
  { re: /windows/i, name: 'Windows' },
  { re: /iphone|ipad|ios\b/i, name: 'iOS' },
  { re: /mac os x|macintosh|macos/i, name: 'macOS' },
  { re: /android/i, name: 'Android' },
  { re: /cros\b/i, name: 'ChromeOS' },
  { re: /ubuntu/i, name: 'Ubuntu Linux' },
  { re: /debian/i, name: 'Debian Linux' },
  { re: /fedora/i, name: 'Fedora Linux' },
  { re: /linux|x11/i, name: 'Linux' },
];

/** Headers only phishing frameworks add. */
const TOOLKIT_HEADERS: [RegExp, string][] = [
  [/^x-gophish-/i, 'GoPhish'],
  [/^x-king-?phisher/i, 'King Phisher'],
];

export function analyzeClient(headers: HeaderEntry[], originating: OriginatingInfo, intel?: IntelProvider | null): SenderClient {
  const raw = headers.filter((h) => HEADERS.includes(h.name.toLowerCase())).map((h) => ({ header: h.name, value: h.value.slice(0, 300) }));
  const text = raw.map((r) => r.value).join(' | ');
  const toolkitHeader = headers.find((h) => TOOLKIT_HEADERS.some(([re]) => re.test(h.name)));
  const toolkit = toolkitHeader ? (TOOLKIT_HEADERS.find(([re]) => re.test(toolkitHeader.name)) as [RegExp, string])[1] : null;

  const app = toolkit ? { name: toolkit, kind: 'phishing-toolkit' as const } : APPS.find((a) => a.re.test(text)) ?? null;
  const browserRule = BROWSERS.find((b) => b.re.test(text)) ?? null;
  const browserVersion = browserRule ? (/(?:edg[a-z]*|opr|yabrowser|samsungbrowser|headlesschrome|chrome|crios|firefox|fxios|version|msie|rv)[/ :]([\d.]+)/i.exec(text)?.[1] ?? null) : null;
  const os = OSES.find((o) => o.re.test(text)) ?? null;

  const torHeader = /tor ?browser|torbirdy/i.test(text);
  const torExit = originating.clientIp && intel?.lookupIp ? intel.lookupIp(originating.clientIp) : null;
  const tor: SenderClient['tor'] = torExit
    ? { detected: true, basis: `submitting client IP ${originating.clientIp} is a Tor exit relay (${torExit})` }
    : torHeader
      ? { detected: true, basis: 'the client identifies itself as Tor Browser / TorBirdy' }
      : { detected: false, basis: originating.clientIp ? (intel?.lookupIp ? 'client IP is not on the Tor exit list' : 'client IP recorded, but no Tor exit list is available here') : 'no submitting client IP recorded' };

  return {
    headers: raw,
    app: app?.name ?? null,
    appKind: app?.kind ?? null,
    browser: browserRule?.name ?? null,
    browserVersion,
    os: os?.name ?? null,
    osRisk: os?.risk ?? null,
    tor,
    clientIp: originating.clientIp,
  };
}

/** Findings about the sending client. Weights are deliberately modest: the evidence is self-reported. */
export function clientFindings(c: SenderClient): Finding[] {
  const out: Finding[] = [];
  const ev = (): Evidence[] => [...c.headers.slice(0, 3).map((h) => ({ label: h.header, value: h.value, mono: true })), ...(c.clientIp ? [{ label: 'Client IP', value: c.clientIp, mono: true }] : [])];
  const add = (id: string, severity: Finding['severity'], weight: number, title: string, detail: string): void => {
    out.push({ id, category: 'route', severity, weight, title, detail, evidence: ev(), refs: ['header:User-Agent', 'header:X-Mailer'] });
  };
  if (c.appKind === 'phishing-toolkit')
    add('client.phishing-toolkit', 'critical', 3.0, `Sent with the phishing framework ${c.app}`, `The message carries the signature of ${c.app}, a tool built to run phishing campaigns. Legitimate senders essentially never use it outside authorised security exercises; check whether your security team runs a simulation.`);
  if (c.tor.detected)
    add('client.tor', 'high', 1.6, 'Composed over Tor', `The sender hid their network location: ${c.tor.basis}. Tor has legitimate privacy uses, but a business or brand mailing you through Tor is a strong anomaly.`);
  if (c.osRisk === 'offensive')
    add('client.offensive-os', 'high', 1.4, `Composed on ${c.os}`, `${c.os} is a penetration-testing distribution. Ordinary senders, companies and services do not write mail from it.`);
  if (c.osRisk === 'anonymity')
    add('client.anonymity-os', 'medium', 0.9, `Composed on ${c.os}`, `${c.os} is an operating system built to hide the user's identity and location.`);
  if (c.appKind === 'script' && c.app !== 'PHPMailer')
    add('client.scripted', 'medium', 0.8, `Sent by a script (${c.app})`, `The message was generated by ${c.app}, not by a person's mail program or a mailing service.`);
  if (c.osRisk === 'end-of-life')
    add('client.eol-os', 'low', 0.3, `Composed on ${c.os} (no longer supported)`, `${c.os} has not received security updates for years. Real users still exist, but it is common on compromised machines used to relay mail.`);
  return out;
}
