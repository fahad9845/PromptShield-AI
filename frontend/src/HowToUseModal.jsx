import { TUTORIALS } from './tutorials.js'

export function TutorialDiagram({ diagram }) {
  if (!diagram) return null
  return (
    <svg viewBox="0 0 320 165" className="tutorial-svg" role="img" aria-label="Feature workflow diagram">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#67d6e5" />
        </marker>
      </defs>
      <rect x="2" y="2" width="316" height="161" rx="8" fill="#08121f" stroke="#26384e" />
      {diagram.boxes.map((b, i) => (
        <g key={i}>
          <rect
            x={b.x}
            y={b.y}
            width={b.w}
            height={b.h}
            rx="6"
            fill={b.highlight ? '#10283d' : '#0f1d2f'}
            stroke={b.highlight ? '#67d6e5' : '#334863'}
            strokeWidth={b.highlight ? '1.6' : '1'}
          />
          <text
            x={b.x + b.w / 2}
            y={b.y + b.h / 2 + 4}
            textAnchor="middle"
            fill={b.highlight ? '#8ce8f5' : '#c6d6e7'}
            fontSize="8.5"
            fontFamily="system-ui, sans-serif"
          >
            {b.label}
          </text>
        </g>
      ))}
      {(diagram.arrows || []).map((a, i) => (
        <line
          key={i}
          x1={a.x1}
          y1={a.y1}
          x2={a.x2}
          y2={a.y2}
          stroke="#67d6e5"
          strokeWidth="1.8"
          markerEnd="url(#arrow)"
        />
      ))}
    </svg>
  )
}

export function TutorialContent({ tutorial, onTryDemo }) {
  if (!tutorial) return null
  return (
    <div className="tutorial-body">
      <p><strong>What it does:</strong> {tutorial.whatItDoes}</p>
      <p><strong>Why it is important:</strong> {tutorial.whyImportant}</p>

      <div className="tutorial-diagram-wrap">
        <TutorialDiagram diagram={tutorial.diagram} />
      </div>

      <h4>Step-by-Step Guide</h4>
      <ol className="tutorial-steps">
        {tutorial.steps.map((s, idx) => <li key={idx}>{s}</li>)}
      </ol>

      <div className="tutorial-example-grid">
        <div className="fw-stage">
          <strong>Example Input</strong>
          <p>{tutorial.exampleInput}</p>
        </div>
        <div className="fw-stage">
          <strong>Expected Output</strong>
          <p>{tutorial.expectedOutput}</p>
        </div>
      </div>

      <p className="scan-note"><strong>Output explanation:</strong> {tutorial.outputExplanation}</p>

      <div className="fw-stage" style={{ marginTop: '10px' }}>
        <strong>Common Errors &amp; Solutions</strong>
        <ul>
          {tutorial.commonErrors.map((item, i) => (
            <li key={i}><strong>{item.error}:</strong> {item.solution}</li>
          ))}
        </ul>
      </div>

      {onTryDemo && (
        <div style={{ marginTop: '14px' }}>
          <button type="button" className="button primary small" onClick={() => onTryDemo(tutorial)}>
            Try Demo
          </button>
        </div>
      )}
    </div>
  )
}

export default function HowToUseModal({ pageId, onClose, onTryDemo }) {
  const tutorial = TUTORIALS[pageId] ?? TUTORIALS.dashboard
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="how-to-use-title">
      <div className="modal-card">
        <div className="section-heading">
          <h2 id="how-to-use-title">How to Use: {tutorial.title}</h2>
          <button type="button" className="button secondary small" onClick={onClose}>Close</button>
        </div>
        <TutorialContent tutorial={tutorial} onTryDemo={onTryDemo} />
      </div>
    </div>
  )
}
