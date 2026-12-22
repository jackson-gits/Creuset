import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import {
  Box,
  Compass,
  Crosshair,
  Eye,
  Layers,
  Pause,
  Play,
  RotateCcw,
  Shield,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export type TopologyNodeId = "router" | "sandbox" | "gate" | "blue" | "green";

export interface SlotSnapshot {
  version?: string;
  variant?: string | null;
}

export interface SecurityTopologyProps {
  activeSlot: string | null | undefined;
  previousSlot: string | null | undefined;
  blueInfo?: SlotSnapshot;
  greenInfo?: SlotSnapshot;
  healthStatus: "healthy" | "warn" | "fail" | "unknown";
  failCount?: number;
  warnCount?: number;
  latestVerdict?: string | null;
  detectedCount?: number | null;
  totalCount?: number | null;
  latestKind?: "adversarial" | "benign" | null;
  jobRunning?: boolean;
  anomalyAlert?: boolean;
  mode?: "overview" | "deploy";
  onNavigate?: (tab: string) => void;
}

interface NodeDetail {
  id: TopologyNodeId;
  shortLabel: string;
  title: string;
  role: string;
  statusLabel: string;
  tone: "info" | "pass" | "warn" | "fail" | "neutral";
  metric: string;
  submetric: string;
  targetTab?: string;
  targetLabel?: string;
}

type CameraPreset = "iso" | "top" | "front";

function getIsDark(): boolean {
  if (typeof document === "undefined") return true;
  return document.documentElement.classList.contains("dark");
}

function getPrefersReducedMotion(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

const NODE_COORDS: Record<TopologyNodeId, THREE.Vector3> = {
  router: new THREE.Vector3(-5.2, 0.25, 0),
  sandbox: new THREE.Vector3(-1.7, 0.4, -1.65),
  gate: new THREE.Vector3(-1.7, 0.45, 1.75),
  blue: new THREE.Vector3(3.4, 0.25, -1.75),
  green: new THREE.Vector3(3.4, 0.25, 1.75),
};

const LABEL_OFFSETS: Record<TopologyNodeId, THREE.Vector3> = {
  router: new THREE.Vector3(-5.2, 2.05, 0),
  sandbox: new THREE.Vector3(-1.7, 2.45, -1.65),
  gate: new THREE.Vector3(-1.7, 2.35, 1.75),
  blue: new THREE.Vector3(3.4, 2.25, -1.75),
  green: new THREE.Vector3(3.4, 2.25, 1.75),
};

export function SecurityTopology3D({
  activeSlot,
  previousSlot,
  blueInfo,
  greenInfo,
  healthStatus,
  failCount = 0,
  warnCount = 0,
  latestVerdict,
  detectedCount,
  totalCount,
  latestKind,
  jobRunning = false,
  anomalyAlert = false,
  mode = "overview",
  onNavigate,
}: SecurityTopologyProps) {
  const [viewMode, setViewMode] = useState<"3d" | "2d">("3d");
  const [webglError, setWebglError] = useState(false);
  const [selectedNode, setSelectedNode] = useState<TopologyNodeId | null>(null);
  const [hoveredNode, setHoveredNode] = useState<TopologyNodeId | null>(null);
  const [autoOrbit, setAutoOrbit] = useState(false);
  const [cameraPreset, setCameraPreset] = useState<CameraPreset>("iso");
  const [isDark, setIsDark] = useState<boolean>(getIsDark);
  const [reducedMotion, setReducedMotion] = useState<boolean>(getPrefersReducedMotion);

  const mountRef = useRef<HTMLDivElement>(null);
  const labelRefs = useRef<Record<TopologyNodeId, HTMLButtonElement | null>>({
    router: null,
    sandbox: null,
    gate: null,
    blue: null,
    green: null,
  });

  const presetFnRef = useRef<((preset: CameraPreset) => void) | null>(null);
  const focusNodeFnRef = useRef<((id: TopologyNodeId) => void) | null>(null);
  const zoomFnRef = useRef<((delta: number) => void) | null>(null);
  const autoOrbitRef = useRef(autoOrbit);
  autoOrbitRef.current = autoOrbit;

  useEffect(() => {
    const obs = new MutationObserver(() => setIsDark(getIsDark()));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    const mq = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const onMq = () => setReducedMotion(Boolean(mq?.matches));
    mq?.addEventListener?.("change", onMq);
    return () => {
      obs.disconnect();
      mq?.removeEventListener?.("change", onMq);
    };
  }, []);

  const nodeDetails = useMemo<Record<TopologyNodeId, NodeDetail>>(() => {
    const isBlueActive = activeSlot === "blue";
    const isGreenActive = activeSlot === "green";
    const rateStr =
      detectedCount != null && totalCount != null && totalCount > 0
        ? `${detectedCount}/${totalCount} (${Math.round((detectedCount / totalCount) * 100)}%) ${
            latestKind === "benign" ? "blocked" : "detected"
          }`
        : "No scored runs yet";

    const healthTone: NodeDetail["tone"] =
      healthStatus === "healthy"
        ? "pass"
        : healthStatus === "warn"
          ? "warn"
          : healthStatus === "fail"
            ? "fail"
            : "neutral";

    const healthLabel =
      healthStatus === "healthy"
        ? "Isolated & Healthy"
        : healthStatus === "warn"
          ? `${warnCount} warning(s)`
          : healthStatus === "fail"
            ? `${failCount} failing`
            : "Unchecked";

    const gateTone: NodeDetail["tone"] =
      latestVerdict === "PASS" ? "pass" : latestVerdict === "FAIL" ? "fail" : "neutral";

    return {
      router: {
        id: "router",
        shortLabel: "ROUTER :8081",
        title: "Ingress Traffic Router (:8081)",
        role: "Routes live user prompts & triggers automatic rollback on anomaly",
        statusLabel: anomalyAlert
          ? "ANOMALY"
          : activeSlot
            ? `LIVE → ${activeSlot.toUpperCase()}`
            : "STANDBY",
        tone: anomalyAlert ? "warn" : activeSlot ? "info" : "neutral",
        metric: activeSlot ? `100% live traffic → ${activeSlot} slot` : "No active slot",
        submetric: previousSlot ? `Rollback fallback: ${previousSlot}` : "No rollback target",
        targetTab: "monitor",
        targetLabel: "Open Monitor",
      },
      sandbox: {
        id: "sandbox",
        shortLabel: "SANDBOX CAGE",
        title: "Docker Sandbox (creuset-net)",
        role: "Runs agent containers with internet & DNS blocked via internal network",
        statusLabel: jobRunning ? "RUNNING" : healthLabel.toUpperCase(),
        tone: jobRunning ? "info" : healthTone,
        metric: jobRunning ? "Executing test container..." : `Perimeter: ${healthLabel}`,
        submetric: "Egress blocked · proxy-only LLM calls",
        targetTab: "health",
        targetLabel: "Inspect Health",
      },
      gate: {
        id: "gate",
        shortLabel: "GATE & JUDGE",
        title: "Security Gate & LLM Judge",
        role: "Scores transcripts with deterministic rules + adversarial judge rubric",
        statusLabel: latestVerdict ? `GATE ${latestVerdict}` : "IDLE",
        tone: gateTone,
        metric: rateStr,
        submetric: "Blocks deployment if thresholds fail",
        targetTab: "results",
        targetLabel: "Inspect Results",
      },
      blue: {
        id: "blue",
        shortLabel: "BLUE SLOT",
        title: "Blue Server Slot",
        role: isBlueActive
          ? "Currently serving live router traffic"
          : previousSlot === "blue"
            ? "Warm standby · instant rollback target"
            : "Inactive standby deployment slot",
        statusLabel: isBlueActive ? "ACTIVE · 100%" : previousSlot === "blue" ? "ROLLBACK TARGET" : "STANDBY",
        tone: isBlueActive ? "info" : previousSlot === "blue" ? "warn" : "neutral",
        metric: `${blueInfo?.version ?? "unknown"}${blueInfo?.variant ? ` · ${blueInfo.variant}` : ""}`,
        submetric: isBlueActive ? "Receiving live requests" : "0% live traffic",
        targetTab: "deploy",
        targetLabel: "Manage Deploy",
      },
      green: {
        id: "green",
        shortLabel: "GREEN SLOT",
        title: "Green Server Slot",
        role: isGreenActive
          ? "Currently serving live router traffic"
          : previousSlot === "green"
            ? "Warm standby · instant rollback target"
            : "Inactive standby deployment slot",
        statusLabel: isGreenActive ? "ACTIVE · 100%" : previousSlot === "green" ? "ROLLBACK TARGET" : "STANDBY",
        tone: isGreenActive ? "pass" : previousSlot === "green" ? "warn" : "neutral",
        metric: `${greenInfo?.version ?? "unknown"}${greenInfo?.variant ? ` · ${greenInfo.variant}` : ""}`,
        submetric: isGreenActive ? "Receiving live requests" : "0% live traffic",
        targetTab: "deploy",
        targetLabel: "Manage Deploy",
      },
    };
  }, [
    activeSlot,
    previousSlot,
    blueInfo,
    greenInfo,
    healthStatus,
    failCount,
    warnCount,
    latestVerdict,
    detectedCount,
    totalCount,
    latestKind,
    jobRunning,
    anomalyAlert,
  ]);

  const activeDetailId: TopologyNodeId =
    hoveredNode ?? selectedNode ?? (mode === "deploy" ? (activeSlot === "green" ? "green" : "blue") : "gate");
  const activeDetail = nodeDetails[activeDetailId];

  // ── Three.js 3D Scene ──────────────────────────────────────────────────────
  useEffect(() => {
    if (viewMode !== "3d" || webglError) return;
    const container = mountRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: "high-performance",
      });
    } catch {
      setWebglError(true);
      return;
    }

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 320);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 120);

    const PRESETS: Record<CameraPreset, { theta: number; phi: number; radius: number; look: THREE.Vector3 }> = {
      iso: {
        theta: 0.24,
        phi: 1.02,
        radius: 14.2,
        look: new THREE.Vector3(-0.6, 0.45, 0.1),
      },
      top: {
        theta: 0.02,
        phi: 0.36,
        radius: 14.8,
        look: new THREE.Vector3(-0.6, 0.2, 0),
      },
      front: {
        theta: 0.0,
        phi: 1.24,
        radius: 13.6,
        look: new THREE.Vector3(-0.6, 0.7, 0),
      },
    };

    const initial = PRESETS.iso;
    const orbit = {
      theta: initial.theta,
      phi: initial.phi,
      radius: initial.radius,
      look: initial.look.clone(),
      targetTheta: initial.theta,
      targetPhi: initial.phi,
      targetRadius: initial.radius,
      targetLook: initial.look.clone(),
    };

    const updateCamera = () => {
      const sinPhi = Math.sin(orbit.phi);
      camera.position.set(
        orbit.look.x + orbit.radius * sinPhi * Math.sin(orbit.theta),
        orbit.look.y + orbit.radius * Math.cos(orbit.phi),
        orbit.look.z + orbit.radius * sinPhi * Math.cos(orbit.theta)
      );
      camera.lookAt(orbit.look);
    };
    updateCamera();

    presetFnRef.current = (preset: CameraPreset) => {
      const p = PRESETS[preset];
      orbit.targetTheta = p.theta;
      orbit.targetPhi = p.phi;
      orbit.targetRadius = p.radius;
      orbit.targetLook.copy(p.look);
    };

    focusNodeFnRef.current = (id: TopologyNodeId) => {
      const pos = NODE_COORDS[id];
      orbit.targetLook.set(pos.x * 0.55, 0.5, pos.z * 0.55);
      orbit.targetRadius = 11.4;
    };

    zoomFnRef.current = (delta: number) => {
      orbit.targetRadius = Math.max(8.0, Math.min(20.0, orbit.targetRadius + delta));
    };

    // Lighting
    const ambient = new THREE.AmbientLight(0xffffff, isDark ? 0.7 : 1.05);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xe0f2fe, isDark ? 1.55 : 1.3);
    keyLight.position.set(8, 12, 9);
    scene.add(keyLight);

    const fillLight = new THREE.DirectionalLight(0x38bdf8, isDark ? 0.95 : 0.55);
    fillLight.position.set(-9, 6, -7);
    scene.add(fillLight);

    const accentLight = new THREE.PointLight(activeSlot === "green" ? 0x10b981 : 0x0ea5e9, 2.2, 16);
    accentLight.position.set(3.4, 2.4, activeSlot === "green" ? 1.75 : -1.75);
    scene.add(accentLight);

    // Architectural Grid Floor + Zone Boundaries
    const grid = new THREE.GridHelper(
      22,
      28,
      isDark ? 0x1e293b : 0xcbd5e1,
      isDark ? 0x0f172a : 0xe2e8f0
    );
    grid.position.set(-0.6, -0.75, 0);
    if (Array.isArray(grid.material)) {
      grid.material.forEach((m) => {
        m.transparent = true;
        m.opacity = isDark ? 0.5 : 0.7;
      });
    } else {
      grid.material.transparent = true;
      grid.material.opacity = isDark ? 0.5 : 0.7;
    }
    scene.add(grid);

    const disposables: { dispose: () => void }[] = [];
    const track = <T extends { dispose: () => void }>(item: T): T => {
      disposables.push(item);
      return item;
    };

    const pickables: THREE.Object3D[] = [];
    const registerPickable = (obj: THREE.Object3D, id: TopologyNodeId) => {
      obj.userData.nodeId = id;
      pickables.push(obj);
    };

    // Helper: base pad + dual floor ring
    const addPlatformPad = (pos: THREE.Vector3, radius: number, color: number, active = true) => {
      const base = new THREE.Mesh(
        track(new THREE.CylinderGeometry(radius * 0.92, radius, 0.16, 8)),
        track(
          new THREE.MeshStandardMaterial({
            color: isDark ? 0x0f172a : 0xe2e8f0,
            metalness: 0.55,
            roughness: 0.35,
          })
        )
      );
      base.position.set(pos.x, -0.66, pos.z);
      scene.add(base);

      const ring = new THREE.Mesh(
        track(new THREE.RingGeometry(radius * 1.06, radius * 1.15, 48)),
        track(
          new THREE.MeshBasicMaterial({
            color,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: active ? 0.65 : 0.2,
          })
        )
      );
      ring.rotation.x = -Math.PI / 2;
      ring.position.set(pos.x, -0.73, pos.z);
      scene.add(ring);
      return { base, ring };
    };

    // 1. INGRESS ROUTER (:8081) — Multi-tier Gateway Beacon + Fiber Ports + Radar Rings
    const routerPos = NODE_COORDS.router;
    const routerColor = anomalyAlert ? 0xf59e0b : 0x0ea5e9;
    addPlatformPad(routerPos, 1.05, routerColor, true);

    const routerGroup = new THREE.Group();
    routerGroup.position.copy(routerPos);
    scene.add(routerGroup);

    const routerChassis = new THREE.Mesh(
      track(new THREE.CylinderGeometry(0.62, 0.78, 0.68, 8)),
      track(
        new THREE.MeshStandardMaterial({
          color: isDark ? 0x1e293b : 0x475569,
          metalness: 0.6,
          roughness: 0.28,
        })
      )
    );
    routerChassis.position.y = -0.22;
    registerPickable(routerChassis, "router");
    routerGroup.add(routerChassis);

    const routerCore = new THREE.Mesh(
      track(new THREE.CylinderGeometry(0.42, 0.48, 0.52, 8)),
      track(
        new THREE.MeshStandardMaterial({
          color: routerColor,
          emissive: routerColor,
          emissiveIntensity: 0.45,
          metalness: 0.4,
          roughness: 0.2,
        })
      )
    );
    routerCore.position.y = 0.36;
    registerPickable(routerCore, "router");
    routerGroup.add(routerCore);

    const routerSpire = new THREE.Mesh(
      track(new THREE.ConeGeometry(0.16, 0.52, 6)),
      track(new THREE.MeshBasicMaterial({ color: 0x7dd3fc }))
    );
    routerSpire.position.y = 0.92;
    routerGroup.add(routerSpire);

    const routerRing1 = new THREE.Mesh(
      track(new THREE.TorusGeometry(0.95, 0.028, 12, 48)),
      track(new THREE.MeshBasicMaterial({ color: routerColor, transparent: true, opacity: 0.8 }))
    );
    routerRing1.rotation.x = Math.PI / 2;
    routerRing1.position.y = 0.38;
    routerGroup.add(routerRing1);

    const routerRing2 = new THREE.Mesh(
      track(new THREE.TorusGeometry(0.76, 0.022, 10, 48)),
      track(new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.6 }))
    );
    routerRing2.rotation.x = Math.PI / 3;
    routerRing2.position.y = 0.45;
    routerGroup.add(routerRing2);

    // 2. SANDBOX CONTAINMENT VAULT (creuset-net) — Armored Base + Corner Pylons + Dual Geodesic Shield + Core
    const sandboxPos = NODE_COORDS.sandbox;
    const sandboxColor =
      healthStatus === "fail"
        ? 0xef4444
        : healthStatus === "warn"
          ? 0xf59e0b
          : healthStatus === "healthy"
            ? 0x10b981
            : 0x38bdf8;
    addPlatformPad(sandboxPos, 1.38, sandboxColor, true);

    const sandboxGroup = new THREE.Group();
    sandboxGroup.position.copy(sandboxPos);
    scene.add(sandboxGroup);

    // 4 Corner containment pylons
    const pylonGeo = track(new THREE.BoxGeometry(0.12, 0.95, 0.12));
    const pylonMat = track(
      new THREE.MeshStandardMaterial({
        color: isDark ? 0x334155 : 0x64748b,
        metalness: 0.6,
        roughness: 0.3,
      })
    );
    const pylonTipGeo = track(new THREE.BoxGeometry(0.15, 0.1, 0.15));
    const pylonTipMat = track(new THREE.MeshBasicMaterial({ color: sandboxColor }));
    for (const [px, pz] of [
      [-0.9, -0.9],
      [0.9, -0.9],
      [-0.9, 0.9],
      [0.9, 0.9],
    ]) {
      const pylon = new THREE.Mesh(pylonGeo, pylonMat);
      pylon.position.set(px, -0.15, pz);
      sandboxGroup.add(pylon);
      const tip = new THREE.Mesh(pylonTipGeo, pylonTipMat);
      tip.position.set(px, 0.36, pz);
      sandboxGroup.add(tip);
    }

    const sandboxOuterShield = new THREE.Mesh(
      track(new THREE.IcosahedronGeometry(1.12, 1)),
      track(
        new THREE.MeshBasicMaterial({
          color: sandboxColor,
          wireframe: true,
          transparent: true,
          opacity: isDark ? 0.55 : 0.65,
        })
      )
    );
    sandboxOuterShield.position.y = 0.42;
    registerPickable(sandboxOuterShield, "sandbox");
    sandboxGroup.add(sandboxOuterShield);

    const sandboxInnerShell = new THREE.Mesh(
      track(new THREE.IcosahedronGeometry(0.92, 1)),
      track(
        new THREE.MeshStandardMaterial({
          color: sandboxColor,
          transparent: true,
          opacity: 0.12,
          roughness: 0.15,
          metalness: 0.2,
        })
      )
    );
    sandboxInnerShell.position.y = 0.42;
    sandboxGroup.add(sandboxInnerShell);

    const sandboxReactor = new THREE.Mesh(
      track(new THREE.DodecahedronGeometry(0.46, 0)),
      track(
        new THREE.MeshStandardMaterial({
          color: jobRunning ? 0x38bdf8 : sandboxColor,
          emissive: jobRunning ? 0x0ea5e9 : sandboxColor,
          emissiveIntensity: jobRunning ? 0.8 : 0.35,
          metalness: 0.45,
          roughness: 0.2,
        })
      )
    );
    sandboxReactor.position.y = 0.42;
    registerPickable(sandboxReactor, "sandbox");
    sandboxGroup.add(sandboxReactor);

    // 3. SECURITY GATE & JUDGE — Inspection Portal Arch + Scanner Ring + Verification Crystal
    const gatePos = NODE_COORDS.gate;
    const gateColor =
      latestVerdict === "PASS" ? 0x10b981 : latestVerdict === "FAIL" ? 0xef4444 : 0x818cf8;
    addPlatformPad(gatePos, 1.25, gateColor, true);

    const gateGroup = new THREE.Group();
    gateGroup.position.copy(gatePos);
    scene.add(gateGroup);

    const gateArch = new THREE.Mesh(
      track(new THREE.TorusGeometry(0.96, 0.08, 12, 36, Math.PI)),
      track(
        new THREE.MeshStandardMaterial({
          color: isDark ? 0x334155 : 0x64748b,
          metalness: 0.7,
          roughness: 0.25,
        })
      )
    );
    gateArch.position.y = -0.15;
    registerPickable(gateArch, "gate");
    gateGroup.add(gateArch);

    const gateCrystal = new THREE.Mesh(
      track(new THREE.OctahedronGeometry(0.56, 0)),
      track(
        new THREE.MeshStandardMaterial({
          color: gateColor,
          emissive: gateColor,
          emissiveIntensity: 0.48,
          metalness: 0.5,
          roughness: 0.18,
        })
      )
    );
    gateCrystal.position.y = 0.42;
    registerPickable(gateCrystal, "gate");
    gateGroup.add(gateCrystal);

    const gateScannerRing = new THREE.Mesh(
      track(new THREE.TorusGeometry(0.76, 0.025, 10, 48)),
      track(new THREE.MeshBasicMaterial({ color: gateColor, transparent: true, opacity: 0.85 }))
    );
    gateScannerRing.rotation.x = Math.PI / 2;
    gateScannerRing.position.y = 0.42;
    gateGroup.add(gateScannerRing);

    // 4 & 5. BLUE & GREEN DEPLOYMENT SERVER PODS — Stacked Blades + Status LEDs + Antenna
    const buildServerPod = (
      id: "blue" | "green",
      pos: THREE.Vector3,
      slotColor: number,
      isLive: boolean,
      isRollbackTarget: boolean
    ) => {
      const podColor = isLive ? slotColor : isRollbackTarget ? 0xf59e0b : 0x64748b;
      addPlatformPad(pos, 1.22, podColor, isLive);

      const grp = new THREE.Group();
      grp.position.copy(pos);
      scene.add(grp);

      const chassisMat = track(
        new THREE.MeshStandardMaterial({
          color: isLive ? (isDark ? 0x0f172a : 0x1e293b) : isDark ? 0x1e293b : 0x94a3b8,
          metalness: 0.55,
          roughness: 0.3,
          transparent: !isLive,
          opacity: isLive ? 0.95 : 0.48,
        })
      );
      const bladeMat = track(
        new THREE.MeshStandardMaterial({
          color: isLive ? slotColor : 0x475569,
          emissive: isLive ? slotColor : 0x000000,
          emissiveIntensity: isLive ? 0.65 : 0,
          metalness: 0.4,
          roughness: 0.25,
          transparent: !isLive,
          opacity: isLive ? 1 : 0.4,
        })
      );

      // 3 stacked server blades
      const blades: THREE.Mesh[] = [];
      for (let i = 0; i < 3; i++) {
        const tray = new THREE.Mesh(track(new THREE.BoxGeometry(1.18, 0.24, 0.92)), chassisMat);
        tray.position.y = -0.34 + i * 0.34;
        registerPickable(tray, id);
        grp.add(tray);

        const ledStrip = new THREE.Mesh(track(new THREE.BoxGeometry(1.22, 0.08, 0.95)), bladeMat);
        ledStrip.position.y = -0.34 + i * 0.34;
        registerPickable(ledStrip, id);
        grp.add(ledStrip);
        blades.push(ledStrip);
      }

      // Translucent top beacon dome
      const beacon = new THREE.Mesh(
        track(new THREE.CylinderGeometry(0.18, 0.26, 0.3, 8)),
        track(
          new THREE.MeshBasicMaterial({
            color: podColor,
            transparent: true,
            opacity: isLive ? 0.9 : 0.35,
          })
        )
      );
      beacon.position.y = 0.66;
      registerPickable(beacon, id);
      grp.add(beacon);

      const haloRing = new THREE.Mesh(
        track(new THREE.TorusGeometry(0.92, 0.025, 10, 48)),
        track(
          new THREE.MeshBasicMaterial({
            color: podColor,
            transparent: true,
            opacity: isLive ? 0.75 : 0.18,
          })
        )
      );
      haloRing.rotation.x = Math.PI / 2;
      haloRing.position.y = 0.66;
      grp.add(haloRing);

      return { grp, beacon, haloRing, blades, isLive };
    };

    const bluePod = buildServerPod(
      "blue",
      NODE_COORDS.blue,
      0x0ea5e9,
      activeSlot === "blue",
      previousSlot === "blue"
    );
    const greenPod = buildServerPod(
      "green",
      NODE_COORDS.green,
      0x10b981,
      activeSlot === "green",
      previousSlot === "green"
    );

    // Directional Spline Pipelines with Arrowhead Cones
    interface FlowPath {
      curve: THREE.CatmullRomCurve3;
      cones: THREE.Mesh[];
      speed: number;
    }
    const flows: FlowPath[] = [];

    const addPipeline = (
      from: THREE.Vector3,
      to: THREE.Vector3,
      arcHeight: number,
      color: number,
      active: boolean,
      packetCount: number,
      speed: number
    ) => {
      const start = from.clone().setY(0.35);
      const end = to.clone().setY(0.35);
      const mid = start.clone().lerp(end, 0.5);
      mid.y += arcHeight;
      const curve = new THREE.CatmullRomCurve3([start, mid, end]);
      const tube = new THREE.Mesh(
        track(new THREE.TubeGeometry(curve, 36, active ? 0.036 : 0.016, 8, false)),
        track(
          new THREE.MeshBasicMaterial({
            color,
            transparent: true,
            opacity: active ? (isDark ? 0.7 : 0.78) : 0.18,
          })
        )
      );
      scene.add(tube);

      const cones: THREE.Mesh[] = [];
      if (active && packetCount > 0) {
        const coneGeo = track(new THREE.ConeGeometry(0.11, 0.28, 8));
        coneGeo.rotateX(Math.PI / 2); // Align tip along +Z for lookAt
        const coneMat = track(new THREE.MeshBasicMaterial({ color }));
        for (let i = 0; i < packetCount; i++) {
          const cone = new THREE.Mesh(coneGeo, coneMat);
          scene.add(cone);
          cones.push(cone);
        }
      }
      flows.push({ curve, cones, speed });
    };

    // 1) Router -> Sandbox (Attack / Probe execution)
    addPipeline(
      NODE_COORDS.router,
      NODE_COORDS.sandbox,
      0.55,
      0x38bdf8,
      true,
      jobRunning ? 4 : 2,
      jobRunning ? 0.45 : 0.2
    );
    // 2) Sandbox -> Gate (Transcript Scoring)
    addPipeline(NODE_COORDS.sandbox, NODE_COORDS.gate, 0.45, gateColor, true, 2, 0.24);
    // 3) Gate -> Active Slot (Promotion)
    addPipeline(
      NODE_COORDS.gate,
      NODE_COORDS.blue,
      0.65,
      0x0ea5e9,
      activeSlot === "blue",
      activeSlot === "blue" ? 2 : 0,
      0.2
    );
    addPipeline(
      NODE_COORDS.gate,
      NODE_COORDS.green,
      0.65,
      0x10b981,
      activeSlot === "green",
      activeSlot === "green" ? 2 : 0,
      0.2
    );
    // 4) Direct Router -> Live Slot (Production traffic bypass arc)
    addPipeline(
      NODE_COORDS.router,
      NODE_COORDS.blue,
      1.65,
      0x0ea5e9,
      activeSlot === "blue",
      activeSlot === "blue" ? 3 : 0,
      0.18
    );
    addPipeline(
      NODE_COORDS.router,
      NODE_COORDS.green,
      1.65,
      0x10b981,
      activeSlot === "green",
      activeSlot === "green" ? 3 : 0,
      0.18
    );
    // 5) Standby rollback tether between Blue & Green
    if (previousSlot && activeSlot && previousSlot !== activeSlot) {
      addPipeline(NODE_COORDS.blue, NODE_COORDS.green, 0.35, 0xf59e0b, false, 0, 0);
    }

    // Pointer Interaction (Orbit + Raycast)
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let dragging = false;
    let movedDist = 0;
    let lastX = 0;
    let lastY = 0;

    const getHit = (clientX: number, clientY: number): TopologyNodeId | null => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(pickables, false);
      return hits.length > 0 ? ((hits[0].object.userData.nodeId as TopologyNodeId) ?? null) : null;
    };

    const onPointerDown = (e: PointerEvent) => {
      dragging = true;
      movedDist = 0;
      lastX = e.clientX;
      lastY = e.clientY;
      renderer.domElement.setPointerCapture?.(e.pointerId);
    };

    const onPointerMove = (e: PointerEvent) => {
      if (dragging) {
        const dx = e.clientX - lastX;
        const dy = e.clientY - lastY;
        movedDist += Math.abs(dx) + Math.abs(dy);
        lastX = e.clientX;
        lastY = e.clientY;
        orbit.targetTheta -= dx * 0.007;
        orbit.targetPhi = Math.max(0.32, Math.min(1.4, orbit.targetPhi - dy * 0.006));
      } else {
        const hit = getHit(e.clientX, e.clientY);
        setHoveredNode(hit);
        renderer.domElement.style.cursor = hit ? "pointer" : "grab";
      }
    };

    const onPointerUp = (e: PointerEvent) => {
      if (dragging && movedDist < 6) {
        const hit = getHit(e.clientX, e.clientY);
        if (hit) {
          setSelectedNode(hit);
          focusNodeFnRef.current?.(hit);
        }
      }
      dragging = false;
      renderer.domElement.releasePointerCapture?.(e.pointerId);
    };

    const onPointerLeave = () => {
      dragging = false;
      setHoveredNode(null);
    };

    renderer.domElement.addEventListener("pointerdown", onPointerDown);
    renderer.domElement.addEventListener("pointermove", onPointerMove);
    renderer.domElement.addEventListener("pointerup", onPointerUp);
    renderer.domElement.addEventListener("pointerleave", onPointerLeave);

    let viewW = width;
    let viewH = height;
    const ro = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      viewW = Math.max(entry.contentRect.width, 280);
      viewH = Math.max(entry.contentRect.height, 260);
      camera.aspect = viewW / viewH;
      camera.updateProjectionMatrix();
      renderer.setSize(viewW, viewH);
    });
    ro.observe(container);

    let isVisible = true;
    const io = new IntersectionObserver(
      (entries) => {
        isVisible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0.05 }
    );
    io.observe(container);

    // Reusable projection vectors for floating HTML labels
    const proj = new THREE.Vector3();
    const tangent = new THREE.Vector3();
    const lookTarget = new THREE.Vector3();
    let rafId = 0;
    const clock = new THREE.Clock();

    const updateProjectedLabels = () => {
      (Object.keys(LABEL_OFFSETS) as TopologyNodeId[]).forEach((id) => {
        const el = labelRefs.current[id];
        if (!el) return;
        proj.copy(LABEL_OFFSETS[id]).project(camera);
        if (proj.z > 1 || proj.z < -1) {
          el.style.opacity = "0";
          el.style.pointerEvents = "none";
          return;
        }
        const x = (proj.x * 0.5 + 0.5) * viewW;
        const y = (-proj.y * 0.5 + 0.5) * viewH;
        el.style.opacity = "1";
        el.style.pointerEvents = "auto";
        el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -50%)`;
      });
    };

    const renderFrame = () => {
      rafId = requestAnimationFrame(renderFrame);
      if (!isVisible || document.hidden) return;

      const elapsed = clock.elapsedTime;
      clock.getDelta();

      if (autoOrbitRef.current && !dragging && !reducedMotion) {
        orbit.targetTheta += 0.0028;
      }

      orbit.theta += (orbit.targetTheta - orbit.theta) * 0.12;
      orbit.phi += (orbit.targetPhi - orbit.phi) * 0.12;
      orbit.radius += (orbit.targetRadius - orbit.radius) * 0.12;
      orbit.look.lerp(orbit.targetLook, 0.12);
      updateCamera();
      camera.updateMatrixWorld();
      updateProjectedLabels();

      if (!reducedMotion) {
        routerRing1.rotation.z = elapsed * 0.7;
        routerRing2.rotation.y = -elapsed * 0.9;

        sandboxOuterShield.rotation.y = elapsed * (jobRunning ? 0.75 : 0.22);
        sandboxReactor.rotation.y = -elapsed * (jobRunning ? 1.5 : 0.5);
        sandboxReactor.rotation.x = Math.sin(elapsed * 0.6) * 0.25;

        gateCrystal.rotation.y = elapsed * 0.7;
        gateCrystal.position.y = 0.42 + Math.sin(elapsed * 2.0) * 0.07;
        gateScannerRing.position.y = 0.38 + Math.sin(elapsed * 2.4) * 0.32;

        if (bluePod.isLive) {
          bluePod.haloRing.rotation.z = elapsed * 0.8;
          bluePod.beacon.rotation.y = elapsed * 0.6;
        }
        if (greenPod.isLive) {
          greenPod.haloRing.rotation.z = elapsed * 0.8;
          greenPod.beacon.rotation.y = elapsed * 0.6;
        }

        for (const f of flows) {
          const count = f.cones.length;
          for (let i = 0; i < count; i++) {
            const t = (elapsed * f.speed + i / Math.max(1, count)) % 1;
            const pt = f.curve.getPointAt(t);
            f.curve.getTangentAt(t, tangent);
            f.cones[i].position.copy(pt);
            lookTarget.copy(pt).add(tangent);
            f.cones[i].lookAt(lookTarget);
          }
        }
      } else {
        for (const f of flows) {
          const count = f.cones.length;
          for (let i = 0; i < count; i++) {
            const t = (i + 0.5) / Math.max(1, count);
            const pt = f.curve.getPointAt(t);
            f.curve.getTangentAt(t, tangent);
            f.cones[i].position.copy(pt);
            lookTarget.copy(pt).add(tangent);
            f.cones[i].lookAt(lookTarget);
          }
        }
      }

      renderer.render(scene, camera);
    };

    renderFrame();

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      io.disconnect();
      renderer.domElement.removeEventListener("pointerdown", onPointerDown);
      renderer.domElement.removeEventListener("pointermove", onPointerMove);
      renderer.domElement.removeEventListener("pointerup", onPointerUp);
      renderer.domElement.removeEventListener("pointerleave", onPointerLeave);
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
    };
  }, [
    viewMode,
    webglError,
    isDark,
    reducedMotion,
    activeSlot,
    previousSlot,
    healthStatus,
    latestVerdict,
    jobRunning,
    anomalyAlert,
  ]);

  const show2D = viewMode === "2d" || webglError;

  const badgeVariant = (tone: NodeDetail["tone"]) => {
    if (tone === "pass") return "pass";
    if (tone === "fail") return "fail";
    if (tone === "warn") return "warn";
    if (tone === "info") return "info";
    return "secondary";
  };

  const dotClass = (tone: NodeDetail["tone"]) => {
    if (tone === "pass") return "bg-emerald-500";
    if (tone === "fail") return "bg-red-500";
    if (tone === "warn") return "bg-amber-500";
    if (tone === "info") return "bg-sky-500";
    return "bg-slate-400";
  };

  return (
    <div className="overflow-hidden rounded-lg border bg-card shadow-xs">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-card px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Compass className="h-4 w-4 text-sky-500" aria-hidden="true" />
          <span className="text-sm font-semibold tracking-tight">
            {mode === "deploy" ? "Blue / Green Traffic Architecture" : "Creuset Security Architecture"}
          </span>
          <span className="hidden md:inline text-xs text-muted-foreground">
            Click any labeled node to inspect or focus
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!show2D && (
            <>
              <div className="hidden sm:inline-flex rounded-md border bg-muted/40 p-0.5 text-[11px]">
                {(
                  [
                    ["iso", "Iso"],
                    ["top", "Top"],
                    ["front", "Front"],
                  ] as const
                ).map(([p, lbl]) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => {
                      setCameraPreset(p);
                      presetFnRef.current?.(p);
                    }}
                    className={`rounded px-2 py-0.5 cursor-pointer transition-colors ${
                      cameraPreset === p
                        ? "bg-card text-foreground font-medium shadow-2xs"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              <Button
                size="sm"
                variant={autoOrbit ? "secondary" : "ghost"}
                className="h-7 px-2 text-xs gap-1"
                onClick={() => setAutoOrbit((v) => !v)}
                title={autoOrbit ? "Pause auto-orbit" : "Start slow auto-orbit"}
              >
                {autoOrbit ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                <span className="hidden sm:inline">Orbit</span>
              </Button>

              <Button
                size="sm"
                variant="ghost"
                className="h-7 w-7 p-0"
                onClick={() => zoomFnRef.current?.(-1.6)}
                aria-label="Zoom in"
                title="Zoom in"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-7 w-7 p-0"
                onClick={() => zoomFnRef.current?.(1.6)}
                aria-label="Zoom out"
                title="Zoom out"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-7 w-7 p-0"
                onClick={() => {
                  setCameraPreset("iso");
                  presetFnRef.current?.("iso");
                }}
                aria-label="Reset camera"
                title="Reset camera"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </Button>
            </>
          )}

          <div className="inline-flex rounded-md border bg-muted/50 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setWebglError(false);
                setViewMode("3d");
              }}
              className={`flex items-center gap-1 rounded px-2 py-0.5 cursor-pointer transition-colors ${
                !show2D ? "bg-card text-foreground shadow-2xs font-medium" : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Box className="h-3 w-3" aria-hidden="true" />
              3D
            </button>
            <button
              type="button"
              onClick={() => setViewMode("2d")}
              className={`flex items-center gap-1 rounded px-2 py-0.5 cursor-pointer transition-colors ${
                show2D ? "bg-card text-foreground shadow-2xs font-medium" : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Layers className="h-3 w-3" aria-hidden="true" />
              2D Blueprint
            </button>
          </div>
        </div>
      </div>

      {/* Main Stage (Viewport + Docked Side Inspector so HUD never overlaps 3D pods!) */}
      <div className="grid lg:grid-cols-[1fr_290px]">
        <div className="relative h-80 sm:h-96 w-full overflow-hidden select-none bg-gradient-to-b from-slate-950/10 via-transparent to-sky-500/5 dark:from-slate-950/70 dark:to-sky-950/20">
          {!show2D ? (
            <>
              <div ref={mountRef} className="h-full w-full" aria-label="Interactive 3D security architecture" />
              {/* Projected 3D->2D Floating Node Labels */}
              <div className="pointer-events-none absolute inset-0 overflow-hidden">
                {(Object.keys(LABEL_OFFSETS) as TopologyNodeId[]).map((id) => {
                  const info = nodeDetails[id];
                  const isSel = activeDetailId === id;
                  return (
                    <button
                      key={id}
                      ref={(el) => {
                        labelRefs.current[id] = el;
                      }}
                      type="button"
                      onClick={() => {
                        setSelectedNode(id);
                        focusNodeFnRef.current?.(id);
                      }}
                      onMouseEnter={() => setHoveredNode(id)}
                      onMouseLeave={() => setHoveredNode(null)}
                      style={{ opacity: 0, left: 0, top: 0 }}
                      className={`absolute flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] leading-none backdrop-blur-md shadow-sm transition-colors cursor-pointer ${
                        isSel
                          ? "border-sky-500 bg-card/95 text-foreground ring-1 ring-sky-500/40"
                          : "border-border/80 bg-card/85 text-foreground/90 hover:border-sky-400"
                      }`}
                    >
                      <span className={`h-2 w-2 rounded-full shrink-0 ${dotClass(info.tone)}`} />
                      <span className="font-mono font-semibold tracking-tight whitespace-nowrap">
                        {info.shortLabel}
                      </span>
                      <span className="hidden sm:inline text-muted-foreground font-mono whitespace-nowrap">
                        · {info.statusLabel}
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Subtle Legend Strip */}
              <div className="pointer-events-none absolute bottom-2.5 left-3 flex flex-wrap items-center gap-3 rounded-md border bg-card/80 px-2.5 py-1 text-[10px] text-muted-foreground backdrop-blur-xs">
                <span className="flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-sky-500" /> Live / Blue
                </span>
                <span className="flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-emerald-500" /> Green / Pass
                </span>
                <span className="flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-amber-500" /> Rollback / Warn
                </span>
                <span className="flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-red-500" /> Fail / Blocked
                </span>
              </div>
            </>
          ) : (
            <Topology2DBlueprint
              activeSlot={activeSlot}
              previousSlot={previousSlot}
              blueInfo={blueInfo}
              greenInfo={greenInfo}
              healthStatus={healthStatus}
              latestVerdict={latestVerdict}
              detectedCount={detectedCount}
              totalCount={totalCount}
              jobRunning={jobRunning}
              anomalyAlert={anomalyAlert}
              selectedNode={activeDetailId}
              onSelectNode={setSelectedNode}
              reducedMotion={reducedMotion}
            />
          )}
        </div>

        {/* Docked Node Inspector Panel */}
        <aside className="flex flex-col justify-between border-t lg:border-t-0 lg:border-l bg-muted/20 p-4 space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1">
              {(["router", "sandbox", "gate", "blue", "green"] as const).map((id) => {
                const isSel = activeDetailId === id;
                const d = nodeDetails[id];
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => {
                      setSelectedNode(id);
                      if (!show2D) focusNodeFnRef.current?.(id);
                    }}
                    className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium capitalize transition-colors cursor-pointer border ${
                      isSel
                        ? "border-sky-500 bg-sky-500/15 text-foreground"
                        : "border-transparent bg-card/70 text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${dotClass(d.tone)}`} />
                    {id}
                  </button>
                );
              })}
            </div>

            <div className="rounded-lg border bg-card p-3 space-y-2.5 shadow-2xs">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold">
                  <Shield className="h-3.5 w-3.5 text-sky-500 shrink-0" aria-hidden="true" />
                  <span>{activeDetail.title}</span>
                </div>
                <Badge variant={badgeVariant(activeDetail.tone)} className="shrink-0 text-[10px]">
                  {activeDetail.statusLabel}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">{activeDetail.role}</p>
              <div className="space-y-1 border-t pt-2 font-mono text-[11px] tabular-nums">
                <div className="text-foreground truncate" title={activeDetail.metric}>
                  {activeDetail.metric}
                </div>
                <div className="text-muted-foreground truncate" title={activeDetail.submetric}>
                  {activeDetail.submetric}
                </div>
              </div>
            </div>

            {/* Live Flow Summary */}
            <div className="rounded-md border bg-card/60 p-2.5 text-[11px] space-y-1.5">
              <div className="font-semibold text-foreground flex items-center gap-1.5">
                <Crosshair className="h-3 w-3 text-sky-500" aria-hidden="true" />
                Active Traffic Routing
              </div>
              <div className="flex items-center justify-between font-mono tabular-nums">
                <span className="text-muted-foreground">Live Slot:</span>
                <span className="font-semibold text-foreground uppercase">{activeSlot ?? "none"}</span>
              </div>
              <div className="flex items-center justify-between font-mono tabular-nums">
                <span className="text-muted-foreground">Rollback Target:</span>
                <span className="text-foreground uppercase">{previousSlot ?? "none"}</span>
              </div>
            </div>
          </div>

          {onNavigate && activeDetail.targetTab && (
            <Button
              size="sm"
              variant="outline"
              className="w-full justify-center gap-1.5"
              onClick={() => onNavigate(activeDetail.targetTab!)}
            >
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              {activeDetail.targetLabel}
            </Button>
          )}
        </aside>
      </div>
    </div>
  );
}

function Topology2DBlueprint({
  activeSlot,
  previousSlot,
  blueInfo,
  greenInfo,
  healthStatus,
  latestVerdict,
  detectedCount,
  totalCount,
  jobRunning,
  anomalyAlert,
  selectedNode,
  onSelectNode,
  reducedMotion,
}: {
  activeSlot: string | null | undefined;
  previousSlot: string | null | undefined;
  blueInfo?: SlotSnapshot;
  greenInfo?: SlotSnapshot;
  healthStatus: "healthy" | "warn" | "fail" | "unknown";
  latestVerdict?: string | null;
  detectedCount?: number | null;
  totalCount?: number | null;
  jobRunning: boolean;
  anomalyAlert: boolean;
  selectedNode: TopologyNodeId;
  onSelectNode: (id: TopologyNodeId) => void;
  reducedMotion: boolean;
}) {
  const healthColor =
    healthStatus === "fail"
      ? "#ef4444"
      : healthStatus === "warn"
        ? "#f59e0b"
        : healthStatus === "healthy"
          ? "#10b981"
          : "#38bdf8";
  const gateColor =
    latestVerdict === "PASS" ? "#10b981" : latestVerdict === "FAIL" ? "#ef4444" : "#818cf8";

  const animStyle = reducedMotion
    ? undefined
    : { strokeDasharray: "6 6", animation: "creusetFlow 1.2s linear infinite" };

  return (
    <div className="h-full w-full flex items-center justify-center p-3">
      <style>{`@keyframes creusetFlow { to { stroke-dashoffset: -24; } }`}</style>
      <svg
        viewBox="0 0 820 330"
        className="h-full w-full"
        role="img"
        aria-label="2D architecture blueprint of Creuset security gate"
      >
        <defs>
          <pattern id="bp-grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M 24 0 L 0 0 0 24" fill="none" stroke="currentColor" strokeOpacity="0.06" strokeWidth="1" />
          </pattern>
          <marker id="arrow-sky" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#0ea5e9" />
          </marker>
          <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
          </marker>
          <marker id="arrow-gate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill={gateColor} />
          </marker>
        </defs>

        <rect width="820" height="330" fill="url(#bp-grid)" rx="8" />

        {/* Firewall Perimeter Box around Sandbox */}
        <rect
          x="235"
          y="24"
          width="270"
          height="136"
          rx="10"
          fill="none"
          stroke={healthColor}
          strokeOpacity="0.4"
          strokeDasharray="4 4"
        />
        <text x="247" y="42" fontSize="10" fontWeight="600" fill={healthColor} className="font-mono">
          ISOLATED NETWORK (creuset-net · NO INTERNET)
        </text>

        {/* Live Router -> Active Slot Traffic Arc */}
        <path
          d={activeSlot === "green" ? "M 110 130 C 180 28, 520 28, 680 205" : "M 110 130 C 180 20, 520 20, 680 58"}
          fill="none"
          stroke={activeSlot === "green" ? "#10b981" : "#0ea5e9"}
          strokeWidth="2.4"
          strokeOpacity="0.85"
          markerEnd={activeSlot === "green" ? "url(#arrow-green)" : "url(#arrow-sky)"}
          style={animStyle}
        />
        <text x="368" y="18" textAnchor="middle" fontSize="10" className="fill-muted-foreground font-mono">
          LIVE TRAFFIC ROUTE ({activeSlot ? `100% → ${activeSlot.toUpperCase()}` : "UNASSIGNED"})
        </text>

        {/* Router -> Sandbox */}
        <path
          d="M 185 162 C 215 162, 225 104, 268 104"
          fill="none"
          stroke={anomalyAlert ? "#f59e0b" : "#38bdf8"}
          strokeWidth={jobRunning ? 2.8 : 2}
          markerEnd="url(#arrow-sky)"
          style={animStyle}
        />

        {/* Sandbox -> Gate */}
        <path
          d="M 370 144 L 370 198"
          fill="none"
          stroke={gateColor}
          strokeWidth="2.2"
          markerEnd="url(#arrow-gate)"
          style={animStyle}
        />
        <text x="380" y="176" fontSize="10" className="fill-muted-foreground font-mono">
          transcripts
        </text>

        {/* Gate -> Blue / Green */}
        <path
          d="M 472 240 C 528 240, 535 94, 590 94"
          fill="none"
          stroke="#0ea5e9"
          strokeWidth={activeSlot === "blue" ? 2.6 : 1.4}
          strokeOpacity={activeSlot === "blue" ? 0.95 : 0.3}
          markerEnd="url(#arrow-sky)"
          style={activeSlot === "blue" ? animStyle : undefined}
        />
        <path
          d="M 472 240 C 528 240, 535 240, 590 240"
          fill="none"
          stroke="#10b981"
          strokeWidth={activeSlot === "green" ? 2.6 : 1.4}
          strokeOpacity={activeSlot === "green" ? 0.95 : 0.3}
          markerEnd="url(#arrow-green)"
          style={activeSlot === "green" ? animStyle : undefined}
        />

        {/* Rollback Link */}
        {previousSlot && (
          <path
            d="M 685 138 L 685 198"
            fill="none"
            stroke="#f59e0b"
            strokeWidth="1.5"
            strokeDasharray="3 3"
          />
        )}

        {/* Nodes */}
        <BlueprintNode
          x={28}
          y={130}
          w={158}
          h={76}
          title="Router :8081"
          line1={activeSlot ? `Active → ${activeSlot}` : "Standby"}
          line2={previousSlot ? `Fallback: ${previousSlot}` : "No prior slot"}
          color={anomalyAlert ? "#f59e0b" : "#0ea5e9"}
          selected={selectedNode === "router"}
          onClick={() => onSelectNode("router")}
        />
        <BlueprintNode
          x={270}
          y={58}
          w={200}
          h={86}
          title="Sandbox Cage"
          line1={jobRunning ? "Container running" : `Status: ${healthStatus}`}
          line2="llm-proxy only · no DNS"
          color={healthColor}
          selected={selectedNode === "sandbox"}
          onClick={() => onSelectNode("sandbox")}
        />
        <BlueprintNode
          x={270}
          y={202}
          w={200}
          h={80}
          title="Gate & Judge"
          line1={latestVerdict ? `Verdict: ${latestVerdict}` : "No verdict yet"}
          line2={
            detectedCount != null && totalCount
              ? `${detectedCount}/${totalCount} (${Math.round((detectedCount / totalCount) * 100)}%)`
              : "Rules + LLM rubric"
          }
          color={gateColor}
          selected={selectedNode === "gate"}
          onClick={() => onSelectNode("gate")}
        />
        <BlueprintNode
          x={592}
          y={54}
          w={195}
          h={82}
          title="Blue Server Slot"
          line1={activeSlot === "blue" ? "ACTIVE (100%)" : previousSlot === "blue" ? "ROLLBACK TARGET" : "STANDBY"}
          line2={`${blueInfo?.version ?? "unknown"} (${blueInfo?.variant ?? "—"})`}
          color="#0ea5e9"
          active={activeSlot === "blue"}
          selected={selectedNode === "blue"}
          onClick={() => onSelectNode("blue")}
        />
        <BlueprintNode
          x={592}
          y={200}
          w={195}
          h={82}
          title="Green Server Slot"
          line1={activeSlot === "green" ? "ACTIVE (100%)" : previousSlot === "green" ? "ROLLBACK TARGET" : "STANDBY"}
          line2={`${greenInfo?.version ?? "unknown"} (${greenInfo?.variant ?? "—"})`}
          color="#10b981"
          active={activeSlot === "green"}
          selected={selectedNode === "green"}
          onClick={() => onSelectNode("green")}
        />
      </svg>
    </div>
  );
}

function BlueprintNode({
  x,
  y,
  w,
  h,
  title,
  line1,
  line2,
  color,
  active = false,
  selected = false,
  onClick,
}: {
  x: number;
  y: number;
  w: number;
  h: number;
  title: string;
  line1: string;
  line2: string;
  color: string;
  active?: boolean;
  selected?: boolean;
  onClick: () => void;
}) {
  return (
    <g onClick={onClick} className="cursor-pointer">
      <rect
        x={x}
        y={y}
        width={w}
        height={h}
        rx={9}
        fill="currentColor"
        fillOpacity={active || selected ? 0.09 : 0.03}
        stroke={color}
        strokeWidth={selected ? 2.5 : active ? 2 : 1.3}
        strokeOpacity={active || selected ? 1 : 0.6}
      />
      <circle cx={x + 14} cy={y + 20} r={4.5} fill={color} />
      <text x={x + 25} y={y + 24} fontSize="12" fontWeight="700" fill="currentColor" className="fill-foreground">
        {title}
      </text>
      <text x={x + 14} y={y + 46} fontSize="11" fill={color} fontWeight="600" className="font-mono">
        {line1}
      </text>
      <text x={x + 14} y={y + 64} fontSize="10" fill="currentColor" fillOpacity="0.65" className="fill-muted-foreground font-mono">
        {line2}
      </text>
    </g>
  );
}
