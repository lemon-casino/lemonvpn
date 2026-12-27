// Modern visual polish for Activity & Latency charts:
// - Pill tracks, rounded range bars, semantic health dot colors (<=300ms green, <=900ms amber, >900ms red),
//   compact note chips, and clean group dividers on MarkerPlot (Activity Overview & Subscriptions Latency).
// - Frosted adaptive chart tooltips that flip below near the top edge.
// - Rich 3-stop gradients and round caps on AreaChart & Sparkline curves.
// - Background track ring, padAngle/cornerRadius, and hover dimming on DonutPlot.
// - Crisp 8px pill progress bars on ranking Bar & Meter tracks.
// - Suppressed seasonal corner watermarks behind chart-heavy cards in the Halloween palette.
// - Balanced 2-line truncation on long node names inside Latency summary cards.
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';

function patchFile(directory, relPath, replacements) {
  const full = join(directory, relPath);
  if (!existsSync(full)) return false;
  const original = readFileSync(full, 'utf8');
  const eol = original.includes('\r\n') ? '\r\n' : '\n';
  let text = original.replace(/\r\n/g, '\n');
  let changed = false;
  for (const [marker, target, replacement] of replacements) {
    if (text.includes(marker)) continue;
    if (!text.includes(target)) {
      throw new Error(`prepare-chart-polish: anchor not found in ${relPath} (marker: ${marker.slice(0, 48)})`);
    }
    text = text.replace(target, replacement);
    changed = true;
  }
  if (changed) {
    writeFileSync(full, eol === '\r\n' ? text.replace(/\n/g, '\r\n') : text, 'utf8');
  }
  return changed;
}

export function prepareChartPolish(directory) {
  patchFile(directory, 'src/ui/charts/MarkerPlot.tsx', [
    [
      "tone?: 'positive' | 'notice' | 'negative';",
      "  tone?: 'notice';\n};\n// `notes` are the rows that have no value to draw, summed up in a sentence each (say, which nodes are unavailable).\ntype MarkerGroup = {id: string; label: string; rows: MarkerRow[]; notes: ReactNode[]};\ntype MarkerLegend = {kind: 'dot' | 'ring' | 'line'; label: string; tone?: 'notice'};\n\nfunction Marker({kind, tone}: {kind: MarkerLegend['kind']; tone?: 'notice'}) {",
      "  tone?: 'positive' | 'notice' | 'negative';\n};\n// `notes` are the rows that have no value to draw, summed up in a sentence each (say, which nodes are unavailable).\ntype MarkerGroup = {id: string; label: string; rows: MarkerRow[]; notes: ReactNode[]};\ntype MarkerLegend = {kind: 'dot' | 'ring' | 'line'; label: string; tone?: 'positive' | 'notice' | 'negative'};\n\nfunction Marker({kind, tone}: {kind: MarkerLegend['kind']; tone?: 'positive' | 'notice' | 'negative'}) {"
    ],
    [
      "className={'line' + (row.tone ? ' ' + row.tone : '')}",
      '{line && line.width > 0 && <i className="line" style={{insetInlineStart: `${line.start}%`, width: `${line.width}%`}} />}',
      "{line && line.width > 0 && (\n            <i\n              className={'line' + (row.tone ? ' ' + row.tone : '')}\n              style={{insetInlineStart: `${line.start}%`, width: `${line.width}%`}}\n            />\n          )}"
    ],
    [
      'rp-marker-notes',
      '{group.notes.map((note, index) => (\n            <p key={index} className="rp-note note">\n              {note}\n            </p>\n          ))}',
      '{group.notes.length > 0 && (\n            <div className="rp-marker-notes">\n              {group.notes.map((note, index) => (\n                <span key={index} className="rp-marker-note-chip">\n                  {note}\n                </span>\n              ))}\n            </div>\n          )}'
    ]
  ]);

  patchFile(directory, 'src/ui/charts/AreaCurve.tsx', [
    [
      'stopOpacity={0.36}',
      '      <stop offset="0%" stopColor={color} stopOpacity={0.35} />\n      <stop offset="100%" stopColor={color} stopOpacity={0.03} />',
      '      <stop offset="0%" stopColor={color} stopOpacity={0.36} />\n      <stop offset="55%" stopColor={color} stopOpacity={0.1} />\n      <stop offset="100%" stopColor={color} stopOpacity={0} />'
    ],
    [
      'strokeLinecap="round"',
      '      <path d={fill(points) ?? undefined} stroke="none" fill={`url(#${id})`} fillOpacity={0.6} />\n      <path className="rp-area-curve" d={stroke(points) ?? undefined} stroke={color} strokeWidth={strokeWidth} fill="none" />',
      '      <path d={fill(points) ?? undefined} stroke="none" fill={`url(#${id})`} />\n      <path\n        className="rp-area-curve"\n        d={stroke(points) ?? undefined}\n        stroke={color}\n        strokeWidth={strokeWidth}\n        strokeLinecap="round"\n        strokeLinejoin="round"\n        fill="none"\n      />'
    ]
  ]);

  patchFile(directory, 'src/ui/charts/Sparkline.tsx', [
    [
      'strokeWidth={2} />',
      '<Curve points={points} baseline={y(Math.max(0, domain[0]))} color={color} id={uid} strokeWidth={1.5} />',
      '<Curve points={points} baseline={y(Math.max(0, domain[0]))} color={color} id={uid} strokeWidth={2} />'
    ]
  ]);

  patchFile(directory, 'src/ui/charts/Donut.tsx', [
    [
      'const innerRadius = radius * (46 / 56);',
      "import {ChartTip, useChartTip} from './tip';\nimport {useSelection} from './interaction';\nimport {donutAngles} from './layout';\n\nexport function DonutPlot({label, rows}: {label: string; rows: Array<{name: string; value: number | null; text: string; color: string}>}) {\n  const t = useT();\n  const [ref, size] = useContentSize<HTMLDivElement>(Math.round, 120);\n  const {tip, showAt, hide} = useChartTip();\n  const [selected, setSelected] = useState<number | null>(null);\n  const data = rows.filter((row): row is typeof row & {value: number} => row.value !== null && row.value > 0);\n  const width = size?.width ?? 0;\n  const height = size?.height ?? 0;\n  const angles = donutAngles(data.map(row => row.value));\n  // Preserve Recharts' minimum angle for every nonzero slice, without sorting the legend order.\n  const sectors = pie<(typeof data)[number]>()\n    .sort(null)\n    .value((_, index) => angles[index])(data);\n  // The box sets the ring's size (see `.rp-donut .box`).\n  const radius = Math.min(width, height) / 2;\n  const ring = arc<(typeof sectors)[number]>()\n    .innerRadius(radius * (44 / 56))\n    .outerRadius(radius)\n    .digits(3);",
      "import {usePalette} from './palette';\nimport {ChartTip, useChartTip} from './tip';\nimport {useSelection} from './interaction';\nimport {donutAngles} from './layout';\n\nexport function DonutPlot({label, rows}: {label: string; rows: Array<{name: string; value: number | null; text: string; color: string}>}) {\n  const t = useT();\n  const p = usePalette();\n  const [ref, size] = useContentSize<HTMLDivElement>(Math.round, 120);\n  const {tip, showAt, hide} = useChartTip();\n  const [selected, setSelected] = useState<number | null>(null);\n  const data = rows.filter((row): row is typeof row & {value: number} => row.value !== null && row.value > 0);\n  const width = size?.width ?? 0;\n  const height = size?.height ?? 0;\n  const angles = donutAngles(data.map(row => row.value));\n  // Preserve Recharts' minimum angle for every nonzero slice, without sorting the legend order.\n  const sectors = pie<(typeof data)[number]>()\n    .sort(null)\n    .padAngle(data.length > 1 ? 0.035 : 0)\n    .value((_, index) => angles[index])(data);\n  // The box sets the ring's size (see `.rp-donut .box`).\n  const radius = Math.min(width, height) / 2;\n  const innerRadius = radius * (46 / 56);\n  const strokeWidth = Math.max(2, radius - innerRadius);\n  const ring = arc<(typeof sectors)[number]>()\n    .innerRadius(innerRadius)\n    .outerRadius(radius)\n    .cornerRadius(data.length > 1 ? Math.min(4, strokeWidth / 2) : 0)\n    .digits(3);"
    ],
    [
      'r={innerRadius + strokeWidth / 2}',
      '          <g transform={`translate(${width / 2},${height / 2})`}>\n            {sectors.map((sector, index) => (\n              <path\n                key={data[index].name}\n                d={ring({...sector, endAngle: Math.min(sector.endAngle, sector.startAngle + (359.999 * Math.PI) / 180)}) ?? undefined}\n                fill={data[index].color}\n                stroke="none"\n                onPointerEnter={() => select(index)}\n                onPointerLeave={selection.onPointerLeave}\n              />\n            ))}\n          </g>',
      '          <g transform={`translate(${width / 2},${height / 2})`}>\n            <circle\n              r={innerRadius + strokeWidth / 2}\n              fill="none"\n              stroke={p[\'hl-med\']}\n              strokeWidth={strokeWidth}\n              opacity={0.7}\n            />\n            {sectors.map((sector, index) => (\n              <path\n                key={data[index].name}\n                d={ring({...sector, endAngle: Math.min(sector.endAngle, sector.startAngle + (359.999 * Math.PI) / 180)}) ?? undefined}\n                fill={data[index].color}\n                stroke="none"\n                opacity={selected === null || selected === index ? 1 : 0.45}\n                style={{transition: \'opacity 140ms ease\'}}\n                onPointerEnter={() => select(index)}\n                onPointerLeave={selection.onPointerLeave}\n              />\n            ))}\n          </g>'
    ]
  ]);

  patchFile(directory, 'src/ui/charts/tip.tsx', [
    [
      "const vertical = tip.y < 96 ? ' below' : '';",
      "  const side = tip.x > tip.width - 120 ? 'end' : tip.x < 120 ? 'start' : 'middle';\n  return (\n    <div className={'rp-charttip ' + side} style={{left: tip.x, top: tip.y}} aria-hidden=\"true\">",
      "  const side = tip.x > tip.width - 120 ? 'end' : tip.x < 120 ? 'start' : 'middle';\n  const vertical = tip.y < 96 ? ' below' : '';\n  return (\n    <div className={'rp-charttip ' + side + vertical} style={{left: tip.x, top: tip.y}} aria-hidden=\"true\">"
    ]
  ]);

  patchFile(directory, 'src/ui/styles/charts.css', [
    [
      'min-height: 30px;\n  padding-inline: 8px;',
      '.rp-markerplot .row {\n  min-height: 28px;\n}',
      '.rp-markerplot .row {\n  min-height: 30px;\n  padding-inline: 8px;\n  margin-inline: -8px;\n  border-radius: var(--rp-r-sm, 8px);\n  transition: background 120ms ease;\n}\n.rp-markerplot .row:hover {\n  background: color-mix(in srgb, var(--rp-fill) 65%, transparent);\n}'
    ],
    [
      '.rp-marker-notes',
      '/* The range line and the average ring take the subtle token: quieter than the solid dot, and at least 3:1 on a card\n   in every palette. */\n.rp-markerplot .track .line {\n  position: absolute;\n  top: 50%;\n  height: 2px;\n  translate: 0 -50%;\n  border-radius: 1px;\n  background: var(--rp-subtle);\n}\n.rp-markerplot .track .at.over .rp-marker.dot {\n  border-radius: 50%;\n  border-start-start-radius: 2px;\n  border-end-start-radius: 2px;\n}\n.rp-markerplot .row.more {\n  min-height: 0;\n}\n.rp-markerplot .row.more > .rp-btn {\n  justify-self: start;\n  margin-inline-start: -8px;\n}\n.rp-markerplot .note {\n  margin: var(--rp-space-1) 0 0;\n  overflow-wrap: anywhere;\n}\n.rp-markerplot .track {\n  position: relative;\n  height: 20px;\n}\n.rp-markerplot .track .grid {\n  position: absolute;\n  top: 0;\n  bottom: 0;\n  width: 1px;\n  background: var(--rp-hl-med);\n}\n.rp-markerplot .track .at {\n  position: absolute;\n  top: 50%;\n  translate: calc(-50% * var(--rp-dir)) -50%;\n  display: flex;\n}\n.rp-markerplot h4 {\n  margin: var(--rp-space-2) 0 var(--rp-space-half);\n}\n.rp-marker {\n  display: inline-block;\n  color: var(--rp-subtle);\n}\n.rp-marker.dot {\n  width: 10px;\n  height: 10px;\n  border-radius: 50%;\n  background: currentColor;\n  color: var(--rp-accent);\n}\n.rp-marker.ring {\n  box-sizing: border-box;\n  width: 10px;\n  height: 10px;\n  border: 2px solid var(--rp-subtle);\n  border-radius: 50%;\n  background: var(--rp-base);\n}\n.rp-marker.line {\n  width: 14px;\n  height: 2px;\n  border-radius: 1px;\n  background: var(--rp-subtle);\n}\n.rp-marker.dot.notice {\n  color: var(--rp-notice);\n}',
      '/* Pill track + thick rounded range bar + ringed dot markers for clear visual hierarchy. */\n.rp-markerplot .track .line {\n  position: absolute;\n  top: 50%;\n  height: 4px;\n  translate: 0 -50%;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-accent) 42%, var(--rp-subtle));\n}\n.rp-markerplot .track .line.positive {\n  background: color-mix(in srgb, var(--rp-positive) 55%, transparent);\n}\n.rp-markerplot .track .line.notice {\n  background: color-mix(in srgb, var(--rp-notice) 55%, transparent);\n}\n.rp-markerplot .track .line.negative {\n  background: color-mix(in srgb, var(--rp-negative) 55%, transparent);\n}\n.rp-markerplot .track .at.over .rp-marker.dot {\n  border-radius: 50%;\n  border-start-start-radius: 3px;\n  border-end-start-radius: 3px;\n}\n.rp-markerplot .row.more {\n  min-height: 0;\n}\n.rp-markerplot .row.more > .rp-btn {\n  justify-self: start;\n  margin-inline-start: -8px;\n}\n.rp-markerplot .note {\n  margin: var(--rp-space-1) 0 0;\n  overflow-wrap: anywhere;\n}\n.rp-marker-notes {\n  display: flex;\n  flex-wrap: wrap;\n  gap: 6px;\n  margin-top: 8px;\n  padding-top: 8px;\n  border-top: 1px dashed color-mix(in srgb, var(--rp-hl-high) 70%, transparent);\n}\n.rp-marker-note-chip {\n  display: inline-flex;\n  align-items: center;\n  padding: 2px 9px;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-fill) 78%, transparent);\n  color: var(--rp-subtle);\n  font-size: var(--rp-text-xs);\n  line-height: 18px;\n}\n.rp-markerplot .track {\n  position: relative;\n  height: 22px;\n}\n.rp-markerplot .track::before {\n  content: \'\';\n  position: absolute;\n  inset-inline: 0;\n  top: 50%;\n  height: 6px;\n  translate: 0 -50%;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-hl-med) 68%, transparent);\n}\n.rp-markerplot .track .grid {\n  position: absolute;\n  top: 2px;\n  bottom: 2px;\n  width: 1px;\n  background: color-mix(in srgb, var(--rp-hl-high) 52%, transparent);\n}\n.rp-markerplot .track .at {\n  position: absolute;\n  top: 50%;\n  translate: calc(-50% * var(--rp-dir)) -50%;\n  display: flex;\n  z-index: 1;\n}\n.rp-markerplot h4 {\n  margin: 12px 0 4px;\n  padding-top: 10px;\n  border-top: 1px solid color-mix(in srgb, var(--rp-line) 75%, transparent);\n  font-size: 11.5px;\n  font-weight: 700;\n  letter-spacing: 0.04em;\n  text-transform: uppercase;\n  color: var(--rp-subtle);\n}\n.rp-markerplot section:first-of-type h4 {\n  margin-top: 4px;\n  padding-top: 0;\n  border-top: 0;\n}\n.rp-marker {\n  display: inline-block;\n  color: var(--rp-subtle);\n}\n.rp-marker.dot {\n  width: 12px;\n  height: 12px;\n  border-radius: 50%;\n  background: currentColor;\n  color: var(--rp-accent);\n  box-shadow: 0 0 0 2px var(--rp-base), 0 1px 3px rgba(0, 0, 0, 0.16);\n}\n.rp-marker.ring {\n  box-sizing: border-box;\n  width: 10px;\n  height: 10px;\n  border: 2px solid var(--rp-subtle);\n  border-radius: 50%;\n  background: var(--rp-base);\n}\n.rp-marker.line {\n  width: 14px;\n  height: 4px;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-accent) 45%, var(--rp-subtle));\n}\n.rp-marker.dot.positive {\n  color: var(--rp-positive);\n}\n.rp-marker.dot.notice {\n  color: var(--rp-notice);\n}\n.rp-marker.dot.negative {\n  color: var(--rp-negative);\n}'
    ],
    [
      '.rp-charttip.below',
      '.rp-charttip,\n.rp-boundedtip {\n  padding: var(--rp-space-2) var(--rp-space-3);\n  border-radius: var(--rp-r-md);\n  background-color: var(--rp-text);\n  color: var(--rp-on-text);\n  font-size: var(--rp-text-xs);\n}\n.rp-charttip {\n  position: absolute;\n  z-index: 5;\n  display: flex;\n  flex-direction: column;\n  gap: var(--rp-space-half);\n  line-height: 16px;\n  white-space: nowrap;\n  pointer-events: none;\n  translate: -50% calc(-100% - 12px);\n}\n.rp-charttip.start {\n  translate: -12px calc(-100% - 12px);\n}\n.rp-charttip.end {\n  translate: calc(-100% + 12px) calc(-100% - 12px);\n}',
      '.rp-charttip,\n.rp-boundedtip {\n  padding: 8px 12px;\n  border-radius: 10px;\n  border: 1px solid color-mix(in srgb, var(--rp-on-text) 12%, transparent);\n  background-color: color-mix(in srgb, var(--rp-text) 92%, transparent);\n  backdrop-filter: blur(10px);\n  color: var(--rp-on-text);\n  font-size: var(--rp-text-xs);\n  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.2);\n}\n.rp-charttip {\n  position: absolute;\n  z-index: 8;\n  display: flex;\n  flex-direction: column;\n  gap: 3px;\n  line-height: 16px;\n  white-space: nowrap;\n  pointer-events: none;\n  translate: -50% calc(-100% - 12px);\n}\n.rp-charttip.start {\n  translate: -12px calc(-100% - 12px);\n}\n.rp-charttip.end {\n  translate: calc(-100% + 12px) calc(-100% - 12px);\n}\n.rp-charttip.below {\n  translate: -50% 14px;\n}\n.rp-charttip.start.below {\n  translate: -12px 14px;\n}\n.rp-charttip.end.below {\n  translate: calc(-100% + 12px) 14px;\n}'
    ],
    [
      '-webkit-line-clamp: 2;',
      '.rp-facts .rp-fact-name .rp-big {\n  white-space: normal;\n  overflow-wrap: anywhere;\n  overflow: visible;\n}',
      '.rp-facts .rp-fact-name .rp-big {\n  font-size: clamp(14px, 1.35vw, 17px);\n  line-height: 1.35;\n  font-weight: 650;\n  white-space: normal;\n  overflow-wrap: anywhere;\n  display: -webkit-box;\n  -webkit-line-clamp: 2;\n  -webkit-box-orient: vertical;\n  overflow: hidden;\n}'
    ]
  ]);

  patchFile(directory, 'src/ui/styles/indicators-charts.css', [
    [
      '.rp-bar .track > .fill',
      '.rp-bar .track {\n  height: 4px;\n  border-radius: 2px;\n  background: var(--rp-hl-med);\n  overflow: hidden;\n}',
      '.rp-bar .track {\n  height: 8px;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-hl-med) 85%, transparent);\n  overflow: hidden;\n}\n.rp-bar .track > .fill,\n.rp-bar .track > i,\n.rp-bar .track > span {\n  display: block;\n  height: 100%;\n  border-radius: 999px;\n  transition: width 220ms ease;\n}'
    ],
    [
      'transition: width 220ms ease;\n}\n/* S2 Meter, size S',
      '.rp-meter .track,\n.rp-kv-meter .track {\n  display: block;\n  height: 6px;\n  border-radius: 3px;\n  background: var(--rp-hl-high);\n  overflow: hidden;\n}\n.rp-meter .fill,\n.rp-kv-meter .fill {\n  display: block;\n  height: 100%;\n  background: var(--meter, var(--rp-accent));\n}',
      '.rp-meter .track,\n.rp-kv-meter .track {\n  display: block;\n  height: 8px;\n  border-radius: 999px;\n  background: color-mix(in srgb, var(--rp-hl-high) 70%, transparent);\n  overflow: hidden;\n}\n.rp-meter .fill,\n.rp-kv-meter .fill {\n  display: block;\n  height: 100%;\n  border-radius: 999px;\n  background: var(--meter, var(--rp-accent));\n  transition: width 220ms ease;\n}'
    ],
    [
      'width: var(--rp-ring, 124px);',
      '.rp-donut .box {\n  position: relative;\n  width: var(--rp-ring, 112px);\n  height: var(--rp-ring, 112px);\n  flex-shrink: 0;\n  container-type: inline-size;\n}\n.rp-donut .center {\n  position: absolute;\n  inset: 0;\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  /* A ring shrunk below its size shrinks the total with it, so the total stays inside the hole. */\n  font-size: min(var(--rp-text-2xl), 20cqi);\n  line-height: 28px;\n  font-weight: 700;\n  pointer-events: none;\n}',
      '.rp-donut .box {\n  position: relative;\n  width: var(--rp-ring, 124px);\n  height: var(--rp-ring, 124px);\n  flex-shrink: 0;\n  container-type: inline-size;\n}\n.rp-donut .center {\n  position: absolute;\n  inset: 0;\n  display: flex;\n  align-items: center;\n  justify-content: center;\n  /* A ring shrunk below its size shrinks the total with it, so the total stays inside the hole. */\n  font-size: min(var(--rp-text-2xl), 19cqi);\n  line-height: 28px;\n  font-weight: 700;\n  letter-spacing: -0.02em;\n  font-variant-numeric: tabular-nums;\n  pointer-events: none;\n}'
    ]
  ]);

  patchFile(directory, 'src/ui/styles/palettes/halloween.css', [
    [
      ':has(svg.rp-activity-surface, .rp-markerplot, .rp-bar, .rp-donut, .rp-heatmap, .rp-spark)',
      ":root[data-family='halloween'] .rp-card {\n  --hw-art: url('./halloween/pumpkin.svg');\n  background:\n    var(--hw-art) no-repeat right 10px bottom 10px / 48px auto,\n    var(--rp-base);\n}",
      ":root[data-family='halloween'] .rp-card {\n  --hw-art: url('./halloween/pumpkin.svg');\n  background:\n    var(--hw-art) no-repeat right 10px bottom 10px / 48px auto,\n    var(--rp-base);\n}\n/* Keep chart and data-dense dashboard cards clean and free of background watermarks. */\n:root[data-family='halloween'] .rp-card:has(svg.rp-activity-surface, .rp-markerplot, .rp-bar, .rp-donut, .rp-heatmap, .rp-spark) {\n  background: var(--rp-base);\n}"
    ]
  ]);

  patchFile(directory, 'src/shell/widgets/ContentNodes.tsx', [
    [
      'row.latest <= 300 ?',
      '              rows: measured.map(row => latencyPlotRow(row, t)),',
      "              rows: measured.map(row => {\n                const plot = latencyPlotRow(row, t);\n                return {\n                  ...plot,\n                  tone:\n                    plot.tone ??\n                    (row.latest <= 300 ? ('positive' as const) : row.latest <= 900 ? ('notice' as const) : ('negative' as const))\n                };\n              }),"
    ]
  ]);

  patchFile(directory, 'src/features/nodes/Latency.tsx', [
    [
      'row.latest <= 300 ?',
      '              rows: group.rows.map(row => latencyPlotRow(row, t, hrefs.get(row.id))),',
      "              rows: group.rows.map(row => {\n                const plot = latencyPlotRow(row, t, hrefs.get(row.id));\n                return {\n                  ...plot,\n                  tone:\n                    plot.tone ??\n                    (row.latest <= 300 ? ('positive' as const) : row.latest <= 900 ? ('notice' as const) : ('negative' as const))\n                };\n              }),"
    ]
  ]);
}
