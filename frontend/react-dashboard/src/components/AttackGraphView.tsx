import React, { useState, useEffect, useRef, useMemo } from "react";

interface GraphNode {
  id: string;
  type: string;
  label: string;
  tenant_id?: string;
  properties: Record<string, any>;
  x?: number;
  y?: number;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  confidence: number;
  rationale: string;
  supporting_event_ids: number[];
}

interface AttackPathStep {
  step: number;
  tenant_id: string;
  event_id: number;
  rule: string;
  timestamp: string;
  description: string;
  role: string;
}

interface AttackPathData {
  incident_id: number;
  title: string;
  signature?: string;
  impacted_tenants: string[];
  severity: string;
  risk_score: number;
  attack_steps: AttackPathStep[];
  associated_techniques: any[];
  recommended_next_step: string;
}

interface Props {
  apiBase: string;
  onSelectEvent?: (eventId: number) => void;
  liveTrigger?: number;
}

const NODE_COLORS: Record<string, { fill: string; stroke: string; icon: string }> = {
  tenant_t001: { fill: "#241e12", stroke: "var(--color-gold)", icon: "☁️ AWS" },
  tenant_t002: { fill: "#132338", stroke: "var(--accent-blue)", icon: "☁️ Azure" },
  tenant_t003: { fill: "#221630", stroke: "var(--color-purple)", icon: "☁️ GCP" },
  workload: { fill: "#0d2b33", stroke: "#22d3ee", icon: "📦" },
  process: { fill: "#2d230d", stroke: "#f59e0b", icon: "⚙️" },
  identity: { fill: "#2c1530", stroke: "#e879f9", icon: "👤" },
  network_endpoint: { fill: "#0f2b20", stroke: "#34d399", icon: "🌐" },
  security_event_suspicious: { fill: "#361318", stroke: "#ef4444", icon: "⚠️" },
  security_event_normal: { fill: "#122538", stroke: "#3b82f6", icon: "✓" },
  incident: { fill: "#38111e", stroke: "#f43f5e", icon: "🚨" },
  attack_technique: { fill: "#201a38", stroke: "#818cf8", icon: "🎯" },
};

export default function AttackGraphView({ apiBase, onSelectEvent, liveTrigger }: Props) {
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  // Filters & State
  const [tenantFilter, setTenantFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("none");
  const [attackPath, setAttackPath] = useState<AttackPathData | null>(null);
  const [viewMode, setViewMode] = useState<"topology" | "path">("topology");

  // Canvas Pan & Zoom
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [dragStart, setDragStart] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const svgRef = useRef<SVGSVGElement | null>(null);

  const fetchGraph = async () => {
    try {
      const params = new URLSearchParams();
      if (tenantFilter !== "all") params.append("tenant", tenantFilter);
      if (severityFilter !== "all") params.append("severity", severityFilter);
      if (searchQuery) params.append("search", searchQuery);

      const res = await fetch(`${apiBase}/api/attack-graph?${params.toString()}`);
      if (res.ok) {
        const data = await res.json();
        setNodes(data.nodes || []);
        setEdges(data.edges || []);
      }
    } catch (err) {
      console.error("Failed to load Attack Graph topology", err);
    } finally {
      setLoading(false);
    }
  };

  const fetchAttackPath = async (incId: number) => {
    try {
      const res = await fetch(`${apiBase}/api/attack-graph/incident-path/${incId}`);
      if (res.ok) {
        const pathData = await res.json();
        setAttackPath(pathData);
        setViewMode("path");
      }
    } catch (err) {
      console.error("Failed to load incident attack path", err);
    }
  };

  useEffect(() => {
    fetchGraph();
  }, [tenantFilter, severityFilter, searchQuery, liveTrigger]);

  const handleIncidentSelect = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value;
    setSelectedIncidentId(val);
    if (val !== "none") {
      fetchAttackPath(Number(val));
    } else {
      setAttackPath(null);
      setViewMode("topology");
    }
  };

  // Node Position Calculations for Organic SVG Layout
  const layoutNodes = useMemo(() => {
    const positioned: Record<string, { x: number; y: number }> = {};
    const width = 1100;
    const height = 650;
    const cx = width / 2;
    const cy = height / 2;

    // Anchor Clouds
    positioned["tenant:T001"] = { x: 220, y: 120 };
    positioned["tenant:T002"] = { x: 550, y: 100 };
    positioned["tenant:T003"] = { x: 880, y: 120 };

    // Group other nodes by tenant
    const tenantGroups: Record<string, GraphNode[]> = { T001: [], T002: [], T003: [], other: [] };

    nodes.forEach((n) => {
      if (n.id.startsWith("tenant:")) return;
      const tid = n.tenant_id || "other";
      if (tenantGroups[tid]) {
        tenantGroups[tid].push(n);
      } else {
        tenantGroups.other.push(n);
      }
    });

    // Layout nodes under their tenant anchors
    const anchorMap: Record<string, { x: number; y: number }> = {
      T001: { x: 220, y: 120 },
      T002: { x: 550, y: 100 },
      T003: { x: 880, y: 120 },
    };

    Object.entries(tenantGroups).forEach(([tid, group]) => {
      const anchor = anchorMap[tid] || { x: cx, y: cy };
      const radius = 180;
      group.forEach((node, idx) => {
        const angle = (idx / Math.max(group.length, 1)) * Math.PI * 1.5 + Math.PI * 0.25;
        const dist = 120 + (idx % 3) * 60;
        positioned[node.id] = {
          x: Math.max(50, Math.min(width - 50, anchor.x + Math.cos(angle) * dist)),
          y: Math.max(80, Math.min(height - 60, anchor.y + Math.sin(angle) * dist)),
        };
      });
    });

    // Incidents and Techniques positioned centrally
    nodes
      .filter((n) => n.type === "incident" || n.type === "attack_technique")
      .forEach((n, idx) => {
        positioned[n.id] = {
          x: cx + (idx % 2 === 0 ? -120 : 120) * (Math.floor(idx / 2) + 1),
          y: cy + 140 + (idx % 2) * 80,
        };
      });

    return nodes.map((n) => ({
      ...n,
      x: positioned[n.id]?.x ?? cx,
      y: positioned[n.id]?.y ?? cy,
    }));
  }, [nodes]);

  // Pan & Zoom controls
  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button === 0) {
      setIsDragging(true);
      setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
    }
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (isDragging) {
      setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
    }
  };

  const handleMouseUp = () => setIsDragging(false);

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setSelectedNode(null);
  };

  // Node details & connected edges
  const connectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [selectedNode, edges]);

  const incidentsList = useMemo(() => {
    return nodes.filter((n) => n.type === "incident");
  }, [nodes]);

  const getNodeStyle = (node: GraphNode) => {
    if (node.type === "tenant") {
      const tid = (node.tenant_id || "").toLowerCase();
      return NODE_COLORS[`tenant_${tid}`] || NODE_COLORS.tenant_t001;
    }
    if (node.type === "security_event") {
      return node.properties?.is_suspicious
        ? NODE_COLORS.security_event_suspicious
        : NODE_COLORS.security_event_normal;
    }
    return NODE_COLORS[node.type] || { fill: "#1a1a24", stroke: "#6b7280", icon: "•" };
  };

  return (
    <section className="section-container" id="attack-graph">
      <div className="section-title-row">
        <div>
          <h2>Cross-Cloud Attack Graph</h2>
          <span className="section-badge graph-badge">Interactive Multi-Cloud Security Topology</span>
        </div>
        <div className="intel-tab-pills">
          <button
            className={`pill-btn ${viewMode === "topology" ? "active" : ""}`}
            onClick={() => setViewMode("topology")}
          >
            Topology View ({nodes.length} Nodes, {edges.length} Edges)
          </button>
          <button
            className={`pill-btn ${viewMode === "path" ? "active" : ""}`}
            onClick={() => setViewMode("path")}
            disabled={!attackPath}
          >
            {attackPath ? `Attack Path (#${attackPath.incident_id})` : "Attack Path (Select Incident)"}
          </button>
          <button className="pill-btn refresh-btn" onClick={fetchGraph} title="Refresh Graph Data">
            ⟳ Refresh
          </button>
        </div>
      </div>

      <p className="section-desc">
        Visual relationship graph tracing multi-cloud security entities across AWS, Azure, and GCP. Every node represents an authentic telemetry workload, process, container identity, network endpoint, security event, or MITRE ATT&CK technique with traceable evidence-based edges.
      </p>

      {/* GRAPH TOOLBAR */}
      <div className="graph-toolbar">
        {/* Search */}
        <div className="intel-search-group">
          <span className="search-icon">🔍</span>
          <input
            type="text"
            className="intel-search-input"
            placeholder="Search nodes by event ID, pod, binary, or tenant..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          {searchQuery && (
            <button className="clear-btn" onClick={() => setSearchQuery("")}>
              ✕
            </button>
          )}
        </div>

        {/* Tenant Filter */}
        <div className="intel-select-group">
          <label>Tenant:</label>
          <select
            value={tenantFilter}
            onChange={(e) => setTenantFilter(e.target.value)}
            className="intel-select"
          >
            <option value="all">All Tenants</option>
            <option value="T001">AWS (T001)</option>
            <option value="T002">Azure (T002)</option>
            <option value="T003">GCP (T003)</option>
          </select>
        </div>

        {/* Severity Filter */}
        <div className="intel-select-group">
          <label>Severity:</label>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="intel-select"
          >
            <option value="all">All Severities</option>
            <option value="high">Critical / High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        {/* Incident Focus Dropdown */}
        <div className="intel-select-group">
          <label>Focus Incident:</label>
          <select
            value={selectedIncidentId}
            onChange={handleIncidentSelect}
            className="intel-select incident-select"
          >
            <option value="none">-- All Incidents --</option>
            {incidentsList.map((inc) => (
              <option key={inc.id} value={inc.properties.incident_id}>
                Incident #{inc.properties.incident_id} ({inc.properties.signature || "Coordinated"})
              </option>
            ))}
          </select>
        </div>

        {/* Zoom Controls */}
        <div className="graph-zoom-controls">
          <button className="zoom-btn" onClick={() => setZoom((z) => Math.min(z + 0.2, 2.5))} title="Zoom In">
            +
          </button>
          <button className="zoom-btn" onClick={() => setZoom((z) => Math.max(z - 0.2, 0.4))} title="Zoom Out">
            −
          </button>
          <button className="zoom-btn reset-btn" onClick={resetView} title="Reset Canvas">
            Reset
          </button>
        </div>
      </div>

      {/* GRAPH WORKSPACE */}
      <div className="graph-workspace">
        {viewMode === "topology" ? (
          <div className="graph-canvas-wrapper">
            <svg
              ref={svgRef}
              className="graph-canvas-svg"
              viewBox="0 0 1100 650"
              onMouseDown={handleMouseDown}
              onMouseMove={handleMouseMove}
              onMouseUp={handleMouseUp}
              onMouseLeave={handleMouseUp}
            >
              <defs>
                <marker
                  id="arrowhead"
                  markerWidth="8"
                  markerHeight="6"
                  refX="18"
                  refY="3"
                  orient="auto"
                >
                  <polygon points="0 0, 8 3, 0 6" fill="#888899" opacity="0.75" />
                </marker>
                <marker
                  id="arrowhead-highlight"
                  markerWidth="8"
                  markerHeight="6"
                  refX="18"
                  refY="3"
                  orient="auto"
                >
                  <polygon points="0 0, 8 3, 0 6" fill="var(--color-gold)" />
                </marker>
              </defs>

              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {/* EDGES */}
                {edges.map((edge) => {
                  const sourceNode = layoutNodes.find((n) => n.id === edge.source);
                  const targetNode = layoutNodes.find((n) => n.id === edge.target);
                  if (!sourceNode || !targetNode) return null;

                  const isHighlighted =
                    selectedNode && (edge.source === selectedNode.id || edge.target === selectedNode.id);

                  return (
                    <g key={edge.id} className="graph-edge-group">
                      <line
                        x1={sourceNode.x}
                        y1={sourceNode.y}
                        x2={targetNode.x}
                        y2={targetNode.y}
                        stroke={isHighlighted ? "var(--color-gold)" : "#4b5563"}
                        strokeWidth={isHighlighted ? 2.5 : 1.2}
                        strokeDasharray={edge.relationship_type.includes("MAPS") ? "4 3" : undefined}
                        opacity={isHighlighted ? 1 : 0.6}
                        markerEnd={isHighlighted ? "url(#arrowhead-highlight)" : "url(#arrowhead)"}
                      />
                      {/* Edge label on hover or highlight */}
                      {isHighlighted && (
                        <text
                          x={((sourceNode.x || 0) + (targetNode.x || 0)) / 2}
                          y={((sourceNode.y || 0) + (targetNode.y || 0)) / 2 - 6}
                          fill="var(--color-gold)"
                          fontSize="9"
                          textAnchor="middle"
                          className="edge-label"
                        >
                          {edge.relationship_type}
                        </text>
                      )}
                    </g>
                  );
                })}

                {/* NODES */}
                {layoutNodes.map((node) => {
                  const style = getNodeStyle(node);
                  const isSelected = selectedNode?.id === node.id;
                  const isTenant = node.type === "tenant";

                  return (
                    <g
                      key={node.id}
                      className={`graph-node-group ${isSelected ? "selected" : ""}`}
                      transform={`translate(${node.x}, ${node.y})`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedNode(node);
                      }}
                    >
                      {/* Outer Pulse if Incident or Suspicious */}
                      {node.type === "incident" && (
                        <circle r="26" fill="none" stroke="#f43f5e" strokeWidth="2" opacity="0.4" className="pulse-circle" />
                      )}

                      {/* Main Node Shape */}
                      {isTenant ? (
                        <rect
                          x="-36"
                          y="-22"
                          width="72"
                          height="44"
                          rx="8"
                          fill={style.fill}
                          stroke={isSelected ? "#ffffff" : style.stroke}
                          strokeWidth={isSelected ? 3 : 2}
                        />
                      ) : (
                        <circle
                          r={isSelected ? 20 : 16}
                          fill={style.fill}
                          stroke={isSelected ? "#ffffff" : style.stroke}
                          strokeWidth={isSelected ? 3 : 2}
                        />
                      )}

                      {/* Icon */}
                      <text
                        y={isTenant ? -2 : 4}
                        textAnchor="middle"
                        fontSize={isTenant ? "10" : "12"}
                        fill="#f8fafc"
                        style={{ pointerEvents: "none" }}
                      >
                        {style.icon}
                      </text>

                      {/* Node Label Below */}
                      <text
                        y={isTenant ? 34 : 26}
                        textAnchor="middle"
                        fontSize="10"
                        fill="#cbd5e1"
                        className="node-svg-label"
                      >
                        {node.label.length > 22 ? `${node.label.slice(0, 22)}...` : node.label}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* Canvas Legend */}
            <div className="graph-canvas-legend">
              <span className="legend-item"><span className="legend-dot gold" /> AWS</span>
              <span className="legend-item"><span className="legend-dot blue" /> Azure</span>
              <span className="legend-item"><span className="legend-dot purple" /> GCP</span>
              <span className="legend-item"><span className="legend-dot cyan" /> Workload</span>
              <span className="legend-item"><span className="legend-dot amber" /> Process</span>
              <span className="legend-item"><span className="legend-dot red" /> Suspicious Event</span>
              <span className="legend-item"><span className="legend-dot coral" /> Incident</span>
              <span className="legend-item"><span className="legend-dot indigo" /> MITRE Technique</span>
            </div>
          </div>
        ) : (
          /* CROSS-CLOUD ATTACK PATH VIEW */
          <div className="attack-path-view">
            {attackPath ? (
              <div className="path-container">
                <div className="path-header">
                  <div className="path-title-group">
                    <span className="path-badge">CHRONOLOGICAL CROSS-CLOUD SEQUENCE</span>
                    <h3>{attackPath.title}</h3>
                    <p className="path-signature">Signature: <code>{attackPath.signature || "COORDINATED_PIVOT"}</code></p>
                  </div>
                  <div className="path-metrics">
                    <span className={`severity-tag ${attackPath.severity}`}>
                      {attackPath.severity.toUpperCase()}
                    </span>
                    <span className="risk-score-badge">Risk: {attackPath.risk_score}/100</span>
                  </div>
                </div>

                <div className="path-clouds-bar">
                  <span className="clouds-label">Impacted Boundaries:</span>
                  {attackPath.impacted_tenants?.map((t) => (
                    <span key={t} className={`tenant-tag ${t === "T001" ? "aws" : t === "T002" ? "azure" : "gcp"}`}>
                      {t} {t === "T001" ? "(AWS)" : t === "T002" ? "(Azure)" : "(GCP)"}
                    </span>
                  ))}
                </div>

                {/* Steps Timeline */}
                <div className="path-steps-timeline">
                  {attackPath.attack_steps?.map((step) => (
                    <div key={step.step} className="path-step-card">
                      <div className="step-badge-col">
                        <span className="step-circle">{step.step}</span>
                        <div className="step-line" />
                      </div>
                      <div className="step-body">
                        <div className="step-top">
                          <span className={`tenant-tag ${step.tenant_id === "T001" ? "aws" : step.tenant_id === "T002" ? "azure" : "gcp"}`}>
                            {step.tenant_id}
                          </span>
                          <span className="step-role">{step.role}</span>
                          <span className="step-time">{step.timestamp}</span>
                        </div>
                        <h4 className="step-rule">{step.rule}</h4>
                        <p className="step-desc">{step.description}</p>
                        {step.event_id && onSelectEvent && (
                          <button
                            className="inspect-btn-sm"
                            onClick={() => onSelectEvent(step.event_id)}
                          >
                            Inspect Telemetry Event #{step.event_id} ↗
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>

                {/* Associated Techniques */}
                {attackPath.associated_techniques?.length > 0 && (
                  <div className="path-techniques-box">
                    <h4>Associated MITRE ATT&CK Techniques</h4>
                    <div className="tech-tags-row">
                      {attackPath.associated_techniques.map((tech, idx) => (
                        <div key={idx} className="tech-tag-card">
                          <span className="tech-id">{tech.technique_id}</span>
                          <span className="tech-name">{tech.name}</span>
                          <span className="tech-tactic">{tech.tactic}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Recommended Next Step */}
                <div className="path-recommendation-box">
                  <div className="rec-icon">🛡️</div>
                  <div>
                    <h5>Recommended Investigative Next Step</h5>
                    <p>{attackPath.recommended_next_step}</p>
                  </div>
                </div>
              </div>
            ) : (
              <div className="path-empty">
                <span>Select an incident from the "Focus Incident" dropdown to visualize its cross-cloud pivot path.</span>
              </div>
            )}
          </div>
        )}

        {/* NODE INSPECTION SIDE PANEL */}
        {selectedNode && (
          <aside className="graph-side-panel">
            <div className="panel-header">
              <div className="panel-title-group">
                <span className="node-type-badge">{selectedNode.type.toUpperCase()}</span>
                <h4>{selectedNode.label}</h4>
              </div>
              <button className="close-btn" onClick={() => setSelectedNode(null)}>
                ✕
              </button>
            </div>

            <div className="panel-body">
              <div className="panel-row">
                <span className="panel-key">Node ID:</span>
                <code className="panel-val">{selectedNode.id}</code>
              </div>
              {selectedNode.tenant_id && (
                <div className="panel-row">
                  <span className="panel-key">Cloud Tenant:</span>
                  <span className="panel-val">{selectedNode.tenant_id}</span>
                </div>
              )}

              {/* Node Specific Properties */}
              <div className="panel-section">
                <h5>Properties & Telemetry Evidence</h5>
                <div className="props-list">
                  {Object.entries(selectedNode.properties || {}).map(([k, v]) => (
                    <div key={k} className="prop-row">
                      <span className="prop-k">{k}:</span>
                      <span className="prop-v">{typeof v === "object" ? JSON.stringify(v) : String(v)}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Connected Relationships */}
              <div className="panel-section">
                <h5>Connected Relationships ({connectedEdges.length})</h5>
                {connectedEdges.length === 0 ? (
                  <p className="empty-sub">No adjacent edges found.</p>
                ) : (
                  <div className="edges-list">
                    {connectedEdges.map((e) => {
                      const isSource = e.source === selectedNode.id;
                      const neighborId = isSource ? e.target : e.source;
                      return (
                        <div key={e.id} className="edge-card">
                          <div className="edge-rel-row">
                            <span className="rel-type">{e.relationship_type}</span>
                            <span className="rel-dir">{isSource ? "→ Outbound" : "← Inbound"}</span>
                          </div>
                          <span className="rel-neighbor">{neighborId}</span>
                          {e.rationale && <p className="rel-rat">{e.rationale}</p>}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>

            <div className="panel-footer">
              {selectedNode.properties?.event_id && onSelectEvent && (
                <button
                  className="pill-btn active"
                  onClick={() => onSelectEvent(selectedNode.properties.event_id)}
                >
                  View Event #{selectedNode.properties.event_id} in AI Analysis ↗
                </button>
              )}
            </div>
          </aside>
        )}
      </div>
    </section>
  );
}
