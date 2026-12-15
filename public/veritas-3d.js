/* VERITAS v7.0 — 3D Forensic Pipeline & Evidence Constellation Visualizer */
(() => {
  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const STAGES = [
    { key: "extract", label: "S1 Extractor", tab: "tab-ledger", x: -3.6 },
    { key: "crossexamine", label: "S2 Cross-Examiner", tab: "tab-timeline", x: -1.8 },
    { key: "linkmap", label: "S3 Mechanism", tab: "tab-matrix", x: 0.0 },
    { key: "audit", label: "S4 Adversary", tab: "tab-contradictions", x: 1.8 },
    { key: "verdict", label: "S5 Verdict", tab: "tab-validation", x: 3.6 },
  ];

  function hasWebGL() {
    try {
      const c = document.createElement("canvas");
      return !!(window.THREE && (c.getContext("webgl2") || c.getContext("webgl")));
    } catch (_) {
      return false;
    }
  }

  function parseNum(id) {
    const el = document.getElementById(id);
    if (!el) return 0;
    const m = (el.textContent || "").match(/\d+/);
    return m ? parseInt(m[0], 10) : 0;
  }

  function getStageStatus(key) {
    const el = document.getElementById("pstate-" + key);
    const txt = (el ? el.textContent : "Idle").trim().toLowerCase();
    if (txt.includes("run") || txt.includes("active") || txt.includes("progress")) return "running";
    if (txt.includes("pass") || txt.includes("done") || txt.includes("ok") || txt.includes("valid")) return "done";
    if (txt.includes("fail") || txt.includes("err")) return "error";
    return "idle";
  }

  function initVeritas3D() {
    const deck = document.getElementById("veritas3dDeck");
    const canvas = document.getElementById("veritas3dCanvas");
    const toggleBtn = document.getElementById("toggle3dDeckBtn");
    if (!deck || !canvas) return;

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const collapsed = deck.classList.toggle("collapsed");
        toggleBtn.setAttribute("aria-pressed", collapsed ? "false" : "true");
        toggleBtn.textContent = collapsed ? "Show 3D Deck" : "3D Telemetry Deck";
      });
    }

    // Wire stage chip clicks to focus folder tabs
    document.querySelectorAll(".vt-stage-chip[data-tab]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const targetTab = chip.getAttribute("data-tab");
        const tabBtn = document.querySelector(`.folder-tab[data-tab="${targetTab}"]`);
        if (tabBtn) tabBtn.click();
      });
    });

    if (!hasWebGL()) {
      const msg = document.createElement("div");
      msg.style.cssText =
        "display:flex;align-items:center;justify-content:center;height:100%;font-family:var(--font-mono);font-size:12px;color:#bae6fd;";
      msg.textContent = "3D Pipeline Telemetry Active (Canvas Fallback)";
      canvas.parentElement.appendChild(msg);
      return;
    }

    const wrap = canvas.parentElement;
    const renderer = new THREE.WebGLRenderer({
      canvas,
      alpha: true,
      antialias: true,
      powerPreference: "high-performance",
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, 3.2, 0.1, 100);
    camera.position.set(0, 1.55, 8.2);
    camera.lookAt(0, 0, 0);

    scene.add(new THREE.AmbientLight(0xe0f2fe, 0.85));
    const key = new THREE.DirectionalLight(0x7dd3fc, 1.55);
    key.position.set(4, 6, 5);
    scene.add(key);
    const rim = new THREE.PointLight(0x38bdf8, 1.8, 20);
    rim.position.set(-4, -1.5, 4);
    scene.add(rim);

    const rig = new THREE.Group();
    scene.add(rig);

    // Subtle forensic coordinate grid plane
    const gridHelper = new THREE.GridHelper(12, 24, 0x38bdf8, 0x0ea5e9);
    gridHelper.material.opacity = 0.18;
    gridHelper.material.transparent = true;
    gridHelper.position.y = -1.05;
    rig.add(gridHelper);

    // 5 Stage Polyhedra Pylons + Orbital Rings
    const stageNodes = [];
    STAGES.forEach((st, idx) => {
      const nodeGroup = new THREE.Group();
      nodeGroup.position.set(st.x, 0.05, 0);
      rig.add(nodeGroup);

      const coreMat = new THREE.MeshStandardMaterial({
        color: 0x38bdf8,
        emissive: 0x0369a1,
        emissiveIntensity: 0.45,
        roughness: 0.25,
        metalness: 0.65,
        flatShading: true,
      });
      const coreMesh = new THREE.Mesh(new THREE.OctahedronGeometry(0.46, 0), coreMat);
      nodeGroup.add(coreMesh);

      const haloMat = new THREE.MeshBasicMaterial({
        color: 0xbae6fd,
        transparent: true,
        opacity: 0.42,
      });
      const haloRing = new THREE.Mesh(
        new THREE.TorusGeometry(0.68, 0.018, 8, 36),
        haloMat
      );
      haloRing.rotation.x = Math.PI / 2.2;
      nodeGroup.add(haloRing);

      stageNodes.push({
        meta: st,
        idx,
        group: nodeGroup,
        coreMesh,
        coreMat,
        haloRing,
        haloMat,
      });
    });

    // Connecting Optical Conduits & Telemetry Packets
    const packetMat = new THREE.MeshBasicMaterial({ color: 0xf8fafc });
    const packets = [];
    for (let i = 0; i < STAGES.length - 1; i++) {
      const startX = STAGES[i].x;
      const endX = STAGES[i + 1].x;
      const pts = [
        new THREE.Vector3(startX, 0.05, 0),
        new THREE.Vector3((startX + endX) / 2, 0.38, 0),
        new THREE.Vector3(endX, 0.05, 0),
      ];
      const curve = new THREE.CatmullRomCurve3(pts);
      const tubeGeo = new THREE.TubeGeometry(curve, 20, 0.02, 8, false);
      const tubeMat = new THREE.MeshBasicMaterial({
        color: 0x7dd3fc,
        transparent: true,
        opacity: 0.48,
      });
      rig.add(new THREE.Mesh(tubeGeo, tubeMat));

      const pkt = new THREE.Mesh(new THREE.SphereGeometry(0.065, 10, 10), packetMat);
      rig.add(pkt);
      packets.push({ mesh: pkt, curve, offset: i * 0.23 });
    }

    // Orbiting Evidence & Span Constellation Cloud
    const cloudCount = 110;
    const cloudPos = new Float32Array(cloudCount * 3);
    for (let i = 0; i < cloudCount; i++) {
      cloudPos[i * 3] = (Math.random() - 0.5) * 9.5;
      cloudPos[i * 3 + 1] = (Math.random() - 0.5) * 2.2;
      cloudPos[i * 3 + 2] = (Math.random() - 0.5) * 3.0;
    }
    const cloudGeo = new THREE.BufferGeometry();
    cloudGeo.setAttribute("position", new THREE.BufferAttribute(cloudPos, 3));
    const cloudMat = new THREE.PointsMaterial({
      color: 0xe0f2fe,
      size: 0.065,
      transparent: true,
      opacity: 0.72,
    });
    const cloud = new THREE.Points(cloudGeo, cloudMat);
    rig.add(cloud);

    function syncSize() {
      const w = wrap.clientWidth || 880;
      const h = wrap.clientHeight || 220;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    }
    syncSize();
    window.addEventListener("resize", syncSize);

    // Drag Orbit
    let isDragging = false;
    let prevX = 0;
    let prevY = 0;
    let rotX = 0.08;
    let rotY = 0.0;

    canvas.addEventListener("pointerdown", (e) => {
      isDragging = true;
      prevX = e.clientX;
      prevY = e.clientY;
    });
    window.addEventListener("pointerup", () => {
      isDragging = false;
    });
    window.addEventListener("pointermove", (e) => {
      if (!isDragging) return;
      const dx = e.clientX - prevX;
      const dy = e.clientY - prevY;
      prevX = e.clientX;
      prevY = e.clientY;
      rotY += dx * 0.007;
      rotX = Math.max(-0.4, Math.min(0.55, rotX + dy * 0.005));
    });

    // Live Telemetry Sync with DOM Counters & Stage Badges
    function syncTelemetry() {
      const spans = parseNum("pvSpans");
      const entities = parseNum("pvEntities");
      const timelines = parseNum("pvTimeline");
      const hudSpans = document.getElementById("vtHudSpans");
      const hudEntities = document.getElementById("vtHudEntities");
      const hudTimeline = document.getElementById("vtHudTimeline");
      const hudStatus = document.getElementById("vtHudStatus");
      if (hudSpans) hudSpans.textContent = spans || "—";
      if (hudEntities) hudEntities.textContent = entities || "—";
      if (hudTimeline) hudTimeline.textContent = timelines || "—";

      let activeLabel = "Ready";
      stageNodes.forEach((node) => {
        const st = getStageStatus(node.meta.key);
        const chip = document.querySelector(`.vt-stage-chip[data-stage="${node.meta.key}"]`);
        if (chip) chip.classList.toggle("active", st === "running" || st === "done");
        if (st === "running") {
          activeLabel = node.meta.label;
          node.coreMat.color.setHex(0xfbbf24);
          node.coreMat.emissive.setHex(0xd97706);
          node.haloMat.color.setHex(0xfde68a);
        } else if (st === "done") {
          node.coreMat.color.setHex(0x34d399);
          node.coreMat.emissive.setHex(0x059669);
          node.haloMat.color.setHex(0xa7f3d0);
        } else if (st === "error") {
          node.coreMat.color.setHex(0xf87171);
          node.coreMat.emissive.setHex(0xb91c1c);
          node.haloMat.color.setHex(0xfecaca);
        } else {
          node.coreMat.color.setHex(0x38bdf8);
          node.coreMat.emissive.setHex(0x0369a1);
          node.haloMat.color.setHex(0xbae6fd);
        }
      });

      const valBadge = document.getElementById("validationStatusBadge");
      if (hudStatus && valBadge) {
        hudStatus.textContent = activeLabel !== "Ready" ? activeLabel : valBadge.textContent.trim();
      }
    }

    syncTelemetry();
    const telTimer = setInterval(syncTelemetry, 900);
    window.addEventListener("beforeunload", () => clearInterval(telTimer));

    let t = 0;
    function animate() {
      requestAnimationFrame(animate);
      if (deck.classList.contains("collapsed")) return;
      if (!prefersReduced) {
        t += 0.016;
        if (!isDragging) {
          rotY = Math.sin(t * 0.28) * 0.14;
        }
        rig.rotation.y += (rotY - rig.rotation.y) * 0.1;
        rig.rotation.x += (rotX - rig.rotation.x) * 0.1;

        stageNodes.forEach((node, idx) => {
          node.coreMesh.rotation.y += 0.014;
          node.coreMesh.rotation.x = Math.sin(t + idx) * 0.2;
          node.haloRing.rotation.z += 0.016;
          node.group.position.y = 0.08 + Math.sin(t * 1.4 + idx * 0.9) * 0.08;
        });

        packets.forEach((p) => {
          const u = (t * 0.35 + p.offset) % 1;
          const pos = p.curve.getPointAt(u);
          p.mesh.position.copy(pos);
        });

        cloud.rotation.y += 0.0018;
      }
      renderer.render(scene, camera);
    }
    animate();
  }

  function initCardDepth() {
    if (prefersReduced) return;
    document
      .querySelectorAll(".numeral-cell, .cal-cell")
      .forEach((cell) => {
        cell.addEventListener("pointermove", (e) => {
          const r = cell.getBoundingClientRect();
          if (!r.width || !r.height) return;
          const px = (e.clientX - r.left) / r.width;
          const py = (e.clientY - r.top) / r.height;
          const rx = (0.5 - py) * 7;
          const ry = (px - 0.5) * 7;
          cell.style.transform = `perspective(700px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(
            2
          )}deg) translateY(-2px)`;
        });
        cell.addEventListener("pointerleave", () => {
          cell.style.transform = "";
        });
      });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initVeritas3D();
    initCardDepth();
  });
})();
