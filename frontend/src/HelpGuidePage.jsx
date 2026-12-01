import { TUTORIALS } from './tutorials.js'
import { TutorialContent } from './HowToUseModal.jsx'

export default function HelpGuidePage({ onTryDemo }) {
  return (
    <div className="scans-page">
      <section className="panel">
        <h2>Help &amp; Visual User Guide</h2>
        <p className="section-description">
          Step-by-step visual walkthroughs, example inputs, expected outputs, and troubleshooting for all 9 PromptShield AI features.
        </p>
      </section>
      {Object.values(TUTORIALS).map(tutorial => (
        <section key={tutorial.id} className="panel" aria-labelledby={`guide-${tutorial.id}`}>
          <div className="section-heading">
            <h2 id={`guide-${tutorial.id}`}>{tutorial.title}</h2>
            <a className="button secondary small" href={tutorial.demoHash}>Open feature</a>
          </div>
          <TutorialContent tutorial={tutorial} onTryDemo={onTryDemo} />
        </section>
      ))}
    </div>
  )
}
