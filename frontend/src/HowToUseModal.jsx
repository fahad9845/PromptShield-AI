import { useEffect, useState } from 'react'
import { TUTORIALS } from './tutorials.js'

export function StepAnnotatedSvg({ tutorial, stepIndex = 0 }) {
  const steps = tutorial?.tourSteps || []
  const current = steps[stepIndex] || steps[0]
  if (!current) return null

  const boxes = [
    { x: 14, y: 18, w: 86, h: 128, label: 'Sidebar / Nav', num: 1 },
    { x: 112, y: 18, w: 94, h: 60, label: 'Input & Action', num: 2 },
    { x: 112, y: 86, w: 194, h: 60, label: 'Results & Output', num: 3 },
  ]
  const activeIdx = current.focusBox ?? (stepIndex % 3)

  return (
    <figure style={{ margin: 0 }}>
      <svg viewBox="0 0 320 165" className="tutorial-svg" role="img" aria-label={`${tutorial.title} step ${current.stepNumber} diagram`}>
        <defs>
          <marker id="tour-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
          </marker>
        </defs>
        <rect x="2" y="2" width="316" height="161" rx="8" fill="#07101b" stroke="#1e3a5f" />
        {/* Mock header bar */}
        <rect x="220" y="18" width="86" height="22" rx="4" fill="#0f1d2f" stroke="#284261" />
        <text x="263" y="32" textAnchor="middle" fill="#94a3b8" fontSize="7.5" fontFamily="system-ui, sans-serif">
          {tutorial.title}
        </text>
        <rect x="220" y="46" width="86" height="32" rx="4" fill={activeIdx === 1 ? '#12324d' : '#0f1d2f'} stroke={activeIdx === 1 ? '#38bdf8' : '#284261'} strokeWidth={activeIdx === 1 ? '1.6' : '1'} />
        <text x="263" y="65" textAnchor="middle" fill="#38bdf8" fontSize="7.5" fontWeight="600" fontFamily="system-ui, sans-serif">
          Primary Button
        </text>

        {boxes.map((b, idx) => {
          const isActive = activeIdx === idx
          return (
            <g key={b.label}>
              <rect
                x={b.x}
                y={b.y}
                width={b.w}
                height={b.h}
                rx="6"
                fill={isActive ? '#0f2942' : '#0b1624'}
                stroke={isActive ? '#38bdf8' : '#284261'}
                strokeWidth={isActive ? '1.8' : '1'}
              />
              <text
                x={b.x + b.w / 2}
                y={b.y + b.h / 2 + 3}
                textAnchor="middle"
                fill={isActive ? '#e0f2fe' : '#94a3b8'}
                fontSize="8.5"
                fontWeight={isActive ? '600' : '400'}
                fontFamily="system-ui, sans-serif"
              >
                {b.label}
              </text>
              {/* Numbered circle */}
              <circle cx={b.x + 11} cy={b.y + 11} r="8" fill={isActive ? '#38bdf8' : '#1e3a5f'} />
              <text x={b.x + 11} y={b.y + 14} textAnchor="middle" fill={isActive ? '#04101c' : '#cbd5e1'} fontSize="8" fontWeight="700">
                {idx + 1}
              </text>
            </g>
          )
        })}

        {/* Arrow pointing to active box */}
        {activeIdx === 0 && <line x1="108" y1="45" x2="96" y2="45" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#tour-arrow)" />}
        {activeIdx === 1 && <line x1="218" y1="62" x2="202" y2="56" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#tour-arrow)" />}
        {activeIdx === 2 && <line x1="160" y1="78" x2="160" y2="88" stroke="#38bdf8" strokeWidth="2" markerEnd="url(#tour-arrow)" />}
      </svg>
      <figcaption style={{ marginTop: '8px', fontSize: '13px', color: '#cbd5e1' }}>
        <strong>Step {current.stepNumber} of {steps.length} — {current.title}:</strong> {current.explanation}
      </figcaption>
    </figure>
  )
}

export function TutorialContent({ tutorial, onTryDemo, stepIndex, onStepChange }) {
  const [localStep, setLocalStep] = useState(0)
  const activeStep = typeof stepIndex === 'number' ? stepIndex : localStep
  const setStep = onStepChange || setLocalStep
  if (!tutorial) return null
  const steps = tutorial.tourSteps || []

  return (
    <div className="tutorial-body" style={{ display: 'grid', gap: '12px' }}>
      <div className="tutorial-box">
        <StepAnnotatedSvg tutorial={tutorial} stepIndex={activeStep} />
        {steps.length > 1 && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '10px', gap: '8px' }}>
            <button type="button" className="button secondary small" disabled={activeStep <= 0} onClick={() => setStep(Math.max(0, activeStep - 1))}>
              Previous
            </button>
            <span style={{ fontSize: '12px', color: '#94a3b8' }}>Step {activeStep + 1} / {steps.length}</span>
            <button type="button" className="button secondary small" disabled={activeStep >= steps.length - 1} onClick={() => setStep(Math.min(steps.length - 1, activeStep + 1))}>
              Next
            </button>
          </div>
        )}
      </div>

      <div className="tutorial-example-grid">
        <div className="tutorial-box"><h4>What is this feature?</h4><p style={{ margin: 0 }}>{tutorial.whatItDoes}</p></div>
        <div className="tutorial-box"><h4>Why do we need it?</h4><p style={{ margin: 0 }}>{tutorial.whyWeNeedIt}</p></div>
        <div className="tutorial-box"><h4>When should we use it?</h4><p style={{ margin: 0 }}>{tutorial.whenToUse}</p></div>
        <div className="tutorial-box"><h4>Where should we click?</h4><p style={{ margin: 0 }}>{tutorial.whereToClick}</p></div>
        <div className="tutorial-box"><h4>What input should we provide?</h4><p style={{ margin: 0 }}>{tutorial.exampleInput}</p></div>
        <div className="tutorial-box"><h4>What output should we expect?</h4><p style={{ margin: 0 }}>{tutorial.expectedOutput}</p></div>
        <div className="tutorial-box"><h4>How to understand the result</h4><p style={{ margin: 0 }}>{tutorial.howToUnderstand}</p></div>
        <div className="tutorial-box"><h4>What should we do next?</h4><p style={{ margin: 0 }}>{tutorial.whatNext}</p></div>
      </div>

      {onTryDemo && (
        <div>
          <button type="button" className="button primary small" onClick={() => onTryDemo(tutorial)}>
            Try Example
          </button>
        </div>
      )}
    </div>
  )
}

export default function HowToUseModal({ pageId, onClose, onTryDemo }) {
  const tutorial = TUTORIALS[pageId] || TUTORIALS.dashboard
  const [stepIndex, setStepIndex] = useState(0)
  const steps = tutorial.tourSteps || []
  const current = steps[stepIndex]

  useEffect(() => {
    setStepIndex(0)
  }, [pageId])

  useEffect(() => {
    if (!current?.selector) return undefined
    const el = document.querySelector(current.selector)
    if (!el) return undefined
    el.classList.add('tour-highlight')
    if (typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
    return () => el.classList.remove('tour-highlight')
  }, [current])

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="how-to-use-title">
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <p className="eyebrow" style={{ margin: 0 }}>INTERACTIVE GUIDED TOUR</p>
            <h2 id="how-to-use-title">{tutorial.title} — How to Use</h2>
          </div>
          <div className="page-heading-actions">
            <button type="button" className="button secondary small" onClick={onClose}>Skip</button>
          </div>
        </div>

        <TutorialContent
          tutorial={tutorial}
          onTryDemo={onTryDemo}
          stepIndex={stepIndex}
          onStepChange={setStepIndex}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '16px', paddingTop: '12px', borderTop: '1px solid #172d47' }}>
          <button type="button" className="button secondary small" disabled={stepIndex <= 0} onClick={() => setStepIndex(i => Math.max(0, i - 1))}>
            Back
          </button>
          <div className="page-heading-actions">
            {stepIndex < steps.length - 1 ? (
              <button type="button" className="button primary small" onClick={() => setStepIndex(i => Math.min(steps.length - 1, i + 1))}>
                Next Step
              </button>
            ) : (
              <button type="button" className="button primary small" onClick={onClose}>
                Finish
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
