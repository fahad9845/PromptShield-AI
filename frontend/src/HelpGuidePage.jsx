import { useState } from 'react'
import { GLOSSARY_TERMS, QUICK_START_STEPS, TUTORIALS } from './tutorials.js'
import { TutorialContent } from './HowToUseModal.jsx'

export default function HelpGuidePage({ onTryDemo }) {
  const tutorialList = Object.values(TUTORIALS)
  const [selectedId, setSelectedId] = useState('scans')
  const selectedTutorial = TUTORIALS[selectedId] || tutorialList[0]

  return (
    <div className="scans-page">
      {/* Start Here: Quick Start Guide */}
      <section className="panel" aria-labelledby="quickstart-heading">
        <div className="section-heading">
          <div>
            <h2 id="quickstart-heading">Start Here — 8-Step Quick Start Guide</h2>
            <p className="section-description">
              Follow this beginner-friendly sequence to demonstrate PromptShield AI end-to-end. All sample tests run against local or explicitly authorized applications; rule-based detectors cannot guarantee 100% coverage of novel attacks.
            </p>
          </div>
        </div>
        <ol className="tutorial-steps">
          {QUICK_START_STEPS.map(item => (
            <li key={item.step} style={{ marginBottom: '6px' }}>
              <strong>{item.title}:</strong> {item.detail}{' '}
              <a href={item.hash} style={{ color: '#38bdf8', fontSize: '12px' }}>Open</a>
            </li>
          ))}
        </ol>
      </section>

      {/* Interactive Feature Tutorials */}
      <section className="panel" aria-labelledby="feature-tutorials-heading">
        <div className="section-heading">
          <div>
            <h2 id="feature-tutorials-heading">Interactive Feature Tutorials (All 9 Modules)</h2>
            <p className="section-description">
              Pick any feature below to step through annotated workflow diagrams, inputs, expected outputs, and Try Demo actions.
            </p>
          </div>
          <a className="button secondary small" href={selectedTutorial.demoHash}>Open {selectedTutorial.title}</a>
        </div>

        <div className="subtab-bar" style={{ margin: '12px 0 16px' }}>
          {tutorialList.map(t => (
            <button
              key={t.id}
              type="button"
              className={`button small ${selectedId === t.id ? 'primary' : 'secondary'}`}
              onClick={() => setSelectedId(t.id)}
            >
              {t.title}
            </button>
          ))}
        </div>

        <TutorialContent tutorial={selectedTutorial} onTryDemo={onTryDemo} />
      </section>

      {/* Beginner-Friendly Security Glossary */}
      <section className="panel" aria-labelledby="glossary-heading">
        <h2 id="glossary-heading">Beginner-Friendly Security Glossary</h2>
        <p className="section-description">Plain-English explanations with short examples for every key term used in PromptShield AI.</p>
        <div className="glossary-grid">
          {GLOSSARY_TERMS.map(item => (
            <article key={item.term} className="glossary-card">
              <h4>{item.term}</h4>
              <p>{item.meaning}</p>
              <small>{item.example}</small>
            </article>
          ))}
        </div>
      </section>
    </div>
  )
}
