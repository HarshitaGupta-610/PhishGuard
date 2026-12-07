import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, Ban, Brain, FileSearch, Fingerprint, Globe, Link2, Scale, ShieldCheck, Wrench } from 'lucide-react'
import Logo from '../components/Logo.jsx'
import { useAuth } from '../auth.jsx'

const STEPS = [
  ['parse_email()', 'Headers, body, 2 links, 0 attachments'],
  ['check_email_authentication()', 'SPF fail · DKIM none · DMARC fail'],
  ['analyze_domain()', 'paypa1-secure.top imitates paypal.com'],
  ['analyze_content()', 'Urgency + credential request · ML 99%'],
  ['reasoning', 'credential_harvest_attempt derived (rule R3)'],
  ['verdict', 'Phishing · 96/100 · evidence attached'],
]

function HeroTrace() {
  const [i, setI] = useState(0)
  useEffect(() => {
    const t = setInterval(() => setI((x) => (x >= STEPS.length + 2 ? 0 : x + 1)), 1100)
    return () => clearInterval(t)
  }, [])
  const on = (n) => (i >= n ? ' on' : '')
  return (
    <div className="panel hero-trace" aria-label="Illustrative example of an investigation">
      <div className="mailbox">
        <div className="beam" />
        <div className="hd"><b>From:</b> "PayPal Security" &lt;service@<mark className="high">paypa1-secure.top</mark>&gt;</div>
        <div className="hd"><b>Subject:</b> Action required: your account has been limited</div>
        <div style={{ height: 8 }} />
        <div>Dear customer, we detected <mark>unusual activity</mark>.</div>
        <div><mark>Your account will be suspended within 24 hours.</mark></div>
        <div><mark className="high">Click here to verify your account</mark> →</div>
        <div style={{ color: 'var(--dim)' }}>http://paypa1-secure.top/signin</div>
      </div>
      <div className="trace">
        {STEPS.map(([t, d], n) => (
          <div key={t} className={`step ${n === STEPS.length - 1 ? 'decide' : n === 4 ? 'reason' : 'tool'}${i > n ? '' : ''}`} style={{ opacity: i > n ? 1 : 0.18, transition: 'opacity .4s' }}>
            <div className="ic">{n === STEPS.length - 1 ? <ShieldCheck size={15} /> : n === 4 ? <Brain size={15} /> : <Wrench size={15} />}</div>
            <div><div className="t mono" style={{ fontSize: 13 }}>{t}</div><div className="d">{d}</div></div>
          </div>
        ))}
      </div>
      <div className="sub" style={{ padding: '4px 22px 14px', fontSize: 12 }}>Illustrative example. Real investigations stream the agent's actual steps.</div>
    </div>
  )
}

function Arch() {
  const B = ({ x, y, w, t, m, hot }) => (<g><rect className={`box ${hot ? 'hot' : ''}`} x={x} y={y} width={w} height="58" rx="10" /><text x={x + w / 2} y={y + 26} textAnchor="middle">{t}</text><text className="m" x={x + w / 2} y={y + 44} textAnchor="middle">{m}</text></g>)
  return (
    <svg className="arch" viewBox="0 0 1100 250" role="img" aria-label="Agent architecture: email to planner to tools to evidence to reasoning to decision to report, with a loop back to the planner">
      <B x={10} y={96} w={110} t="Email" m=".eml / paste" />
      <B x={160} y={96} w={130} t="Planner" m="what next?" hot />
      <B x={340} y={14} w={190} t="parse · content · URLs" m="local analysis" />
      <B x={340} y={96} w={190} t="domain · sender · auth" m="lookalikes, SPF/DKIM" />
      <B x={340} y={178} w={190} t="VirusTotal · URLhaus" m="read-only reputation" />
      <B x={580} y={96} w={140} t="Evidence" m="scored, sourced" />
      <B x={760} y={96} w={160} t="Reasoning" m="ML · rules · logic · fuzzy" hot />
      <B x={960} y={96} w={130} t="Verdict" m="+ report" />
      {[[120, 125, 160, 125], [290, 125, 340, 43], [290, 125, 340, 125], [290, 125, 340, 207], [530, 43, 580, 125], [530, 125, 580, 125], [530, 207, 580, 125], [720, 125, 760, 125], [920, 125, 960, 125]].map((l, k) => <path key={k} className="ln" d={`M${l[0]} ${l[1]} C ${l[0] + 28} ${l[1]}, ${l[2] - 28} ${l[3]}, ${l[2]} ${l[3]}`} />)}
      <path className="ln" strokeDasharray="5 5" d="M840 154 C 840 236, 225 236, 225 154" />
      <text className="m" x="530" y="232" textAnchor="middle">missing or ambiguous? plan more investigation</text>
    </svg>
  )
}

const FEATURES = [
  [FileSearch, 'Reads like an analyst', 'Parses headers, MIME parts, HTML links and attachments, then decides which checks the message actually needs.'],
  [Globe, 'Lookalike domain detection', 'Typosquats, homoglyphs, punycode and brand-in-subdomain tricks, with the brand it imitates named.'],
  [Fingerprint, 'Sender identity and authentication', 'SPF, DKIM and DMARC results, alignment, Reply-To and Return-Path mismatches, display-name spoofing.'],
  [Link2, 'Links inspected, never opened', 'URLs are extracted, unmasked and looked up on VirusTotal and URLhaus. Nothing is visited or downloaded.'],
  [Brain, 'ML plus transparent reasoning', 'TF-IDF classifier, a forward-chaining predicate engine and fuzzy logic, combined into a score you can audit.'],
  [Scale, 'Explainable verdicts', 'Every point in the score maps to an evidence item. Missing information is listed, not hidden.'],
]

export default function Landing() {
  const { user } = useAuth()
  const start = user ? '/app/investigate' : '/register'   // new visitors create an account first; signed-in users go straight to work
  return (
    <div className="land">
      <header className="nav">
        <Link to="/" className="brand" style={{ padding: 0 }}><Logo /> PhishGuard</Link>
        <nav className="links"><a href="#how">How it works</a><a href="#features">Capabilities</a><a href="#honest">Guarantees</a></nav>
        <span className="spacer" />
        {user
          ? <><Link className="btn btn-sm" to="/app">Dashboard</Link><Link className="btn btn-primary btn-sm" to="/app/investigate">Investigate an email</Link></>
          : <><Link className="btn btn-sm" to="/login">Sign in</Link><Link className="btn btn-primary btn-sm" to="/register">Create account</Link></>}
      </header>

      <section className="hero">
        <div>
          <h1>Don't just detect.<em>Investigate.</em></h1>
          <p className="lead">PhishGuard is an autonomous agent that works a suspicious email the way a security analyst would: it plans, runs specialised tools, weighs the evidence, asks what is still missing, and shows its work.</p>
          <div className="row wrap" style={{ gap: 12 }}>
            <Link className="btn btn-primary btn-lg" to={start}>{user ? 'Investigate an email' : 'Create your account'} <ArrowRight size={18} /></Link>
            <a className="btn btn-lg btn-ghost" href="#how">See how it works</a>
          </div>
        </div>
        <HeroTrace />
      </section>

      <section className="section" id="how">
        <h2>Not a classifier with a chat box on top</h2>
        <p className="sub">A planner chooses tools from what it has learned so far. Evidence accumulates, three independent scorers vote, and if the result is ambiguous or data is missing, the agent plans another round before it commits to a verdict.</p>
        <div className="panel panel-pad"><Arch /></div>
      </section>

      <section className="section" id="features">
        <h2>What it checks</h2>
        <p className="sub" style={{ marginBottom: 18 }}>Specialised tools, each returning structured evidence with a severity and a score contribution.</p>
        <div className="defs">{FEATURES.map(([I, t, d]) => <div key={t}><I size={26} /><div><h3>{t}</h3><p>{d}</p></div></div>)}</div>
      </section>

      <section className="section" id="honest">
        <h2>Built to be trusted</h2>
        <p className="sub" style={{ marginBottom: 18 }}>Security tooling that guesses is worse than none. These rules are enforced in code and covered by tests.</p>
        <div className="defs">
          <div><Ban size={26} /><div><h3>No link is ever opened</h3><p>Links are analysed as text. Attachments are inspected by name, type and hash and are never executed.</p></div></div>
          <div><ShieldCheck size={26} /><div><h3>No invented intelligence</h3><p>If VirusTotal, URLhaus or Gemini is unavailable, the report says so. Absence of a result is never presented as a clean result.</p></div></div>
        </div>
      </section>

      <div className="cta-band">
        <div><h2 style={{ marginBottom: 6 }}>Got a message you don't trust?</h2><p className="sub">Paste it or drop an .eml file and watch the agent work. {user ? '' : 'Create an account in seconds: just a username and password.'}</p></div>
        <Link className="btn btn-primary btn-lg" to={start}>{user ? 'Start an investigation' : 'Get started'} <ArrowRight size={18} /></Link>
      </div>
      <footer className="foot-land"><span>PhishGuard — Don't Just Detect. Investigate.</span><span>Decision support, not a guarantee. Verify high-stakes messages through a trusted channel.</span></footer>
    </div>
  )
}
