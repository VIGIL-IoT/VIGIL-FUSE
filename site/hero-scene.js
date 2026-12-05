import * as THREE from "three";

const SIGNAL = 0xe34439;
const LAYERS = [
  { y: 1.38, z: 0.62 },
  { y: 0.46, z: 0.22 },
  { y: -0.46, z: -0.22 },
  { y: -1.38, z: -0.62 }
];

function line(points, color, opacity) {
  const geometry = new THREE.BufferGeometry().setFromPoints(
    points.map(([x, y, z]) => new THREE.Vector3(x, y, z))
  );
  const material = new THREE.LineBasicMaterial({ color, transparent: true, opacity });
  return new THREE.Line(geometry, material);
}

export function startHeroScene({ hero, canvas }) {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  if (reducedMotion.matches) return { dispose() {} };

  const smallScreen = window.matchMedia("(max-width: 640px)").matches;
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({
      canvas,
      alpha: true,
      antialias: !smallScreen,
      powerPreference: "low-power",
      stencil: false,
      depth: true
    });
  } catch {
    return { dispose() {} };
  }

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(35, 1, 0.1, 40);
  camera.position.set(0, 0, 9.1);
  const assembly = new THREE.Group();
  assembly.rotation.set(0.16, -0.28, -0.035);
  scene.add(assembly);

  const panelGeometry = new THREE.PlaneGeometry(4.25, 0.78);
  const pointGeometry = new THREE.SphereGeometry(0.045, 8, 6);
  const pointHotGeometry = new THREE.SphereGeometry(0.065, 8, 6);
  const resources = [panelGeometry, pointGeometry, pointHotGeometry];
  const panels = [];

  for (let index = 0; index < LAYERS.length; index += 1) {
    const layer = LAYERS[index];
    const faceMaterial = new THREE.MeshBasicMaterial({
      color: index % 2 === 0 ? 0x353d39 : 0x252d2a,
      transparent: true,
      opacity: 0.23,
      side: THREE.DoubleSide,
      depthWrite: false
    });
    const panel = new THREE.Mesh(panelGeometry, faceMaterial);
    panel.position.set(0, layer.y, layer.z);
    assembly.add(panel);
    resources.push(faceMaterial);

    const edgeMaterial = new THREE.LineBasicMaterial({
      color: index === 2 ? SIGNAL : 0x9da8a0,
      transparent: true,
      opacity: index === 2 ? 0.8 : 0.62
    });
    const edge = new THREE.LineSegments(new THREE.EdgesGeometry(panelGeometry), edgeMaterial);
    edge.position.copy(panel.position);
    assembly.add(edge);
    resources.push(edge.geometry, edgeMaterial);
    panels.push({ panel, edge, baseY: layer.y, baseZ: layer.z, index });

    const gridPoints = [];
    for (let x = -1.72; x <= 1.73; x += 0.575) {
      gridPoints.push([x, -0.31 + layer.y, layer.z + 0.012], [x, 0.31 + layer.y, layer.z + 0.012]);
    }
    for (let y = -0.24; y <= 0.25; y += 0.24) {
      gridPoints.push([-1.96, layer.y + y, layer.z + 0.012], [1.96, layer.y + y, layer.z + 0.012]);
    }
    const gridPositions = gridPoints.flatMap(([x, y, z]) => [x, y, z]);
    const gridGeometry = new THREE.BufferGeometry();
    gridGeometry.setAttribute("position", new THREE.Float32BufferAttribute(gridPositions, 3));
    const gridMaterial = new THREE.LineBasicMaterial({ color: 0x87928a, transparent: true, opacity: 0.17 });
    assembly.add(new THREE.LineSegments(gridGeometry, gridMaterial));
    resources.push(gridGeometry, gridMaterial);

    const nodeXs = [-1.48 + index * 0.16, -0.38, 0.68 - index * 0.1, 1.48 - index * 0.18];
    nodeXs.forEach((x, nodeIndex) => {
      const isSignal = (index + nodeIndex) % 4 === 2;
      const nodeMaterial = new THREE.MeshBasicMaterial({
        color: isSignal ? SIGNAL : 0xd3d6cf,
        transparent: true,
        opacity: isSignal ? 0.95 : 0.78
      });
      const node = new THREE.Mesh(isSignal ? pointHotGeometry : pointGeometry, nodeMaterial);
      node.position.set(x, layer.y + (nodeIndex % 2 ? 0.11 : -0.1), layer.z + 0.035);
      assembly.add(node);
      resources.push(nodeMaterial);
    });
  }

  const traceA = line([
    [-1.48, 1.28, 0.7], [-0.25, 0.56, 0.35], [0.68, -0.35, -0.1], [1.48, -1.48, -0.57]
  ], SIGNAL, 0.86);
  const traceB = line([
    [-0.38, 1.49, 0.7], [-1.2, 0.35, 0.32], [-0.34, -0.48, -0.1], [0.62, -1.27, -0.57]
  ], 0xb7c0b8, 0.48);
  assembly.add(traceA, traceB);
  resources.push(traceA.geometry, traceA.material, traceB.geometry, traceB.material);

  const maxPixelRatio = smallScreen ? 1.2 : 1.45;
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, maxPixelRatio));
  renderer.setClearColor(0x000000, 0);
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  let width = 0;
  let height = 0;
  let active = true;
  let frameId = 0;
  let targetProgress = 0;
  let progress = 0;
  let pointerX = 0;
  let pointerY = 0;
  let targetPointerX = 0;
  let targetPointerY = 0;
  let contextLost = false;

  function resize() {
    const bounds = hero.getBoundingClientRect();
    const nextWidth = Math.max(1, Math.floor(bounds.width));
    const nextHeight = Math.max(1, Math.floor(bounds.height));
    if (nextWidth === width && nextHeight === height) return;
    width = nextWidth;
    height = nextHeight;
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    requestRender();
  }

  function updateScroll() {
    const total = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    targetProgress = THREE.MathUtils.clamp(window.scrollY / total, 0, 1);
    requestRender();
  }

  function updatePointer(event) {
    const bounds = hero.getBoundingClientRect();
    targetPointerX = THREE.MathUtils.clamp(((event.clientX - bounds.left) / bounds.width) * 2 - 1, -1, 1);
    targetPointerY = THREE.MathUtils.clamp(((event.clientY - bounds.top) / bounds.height) * 2 - 1, -1, 1);
    requestRender();
  }

  function render() {
    frameId = 0;
    if (!active || contextLost || document.visibilityState === "hidden") return;
    progress += (targetProgress - progress) * 0.18;
    pointerX += (targetPointerX - pointerX) * 0.15;
    pointerY += (targetPointerY - pointerY) * 0.15;
    assembly.rotation.y = -0.28 + progress * 0.34 + pointerX * 0.055;
    assembly.rotation.x = 0.16 + progress * 0.12 - pointerY * 0.035;
    for (const layer of panels) {
      const direction = layer.index - 1.5;
      layer.panel.position.y = layer.baseY + direction * progress * 0.035;
      layer.edge.position.y = layer.panel.position.y;
      layer.panel.position.z = layer.baseZ + direction * progress * 0.024;
      layer.edge.position.z = layer.panel.position.z;
    }
    renderer.render(scene, camera);
    hero.classList.add("is-live");
    if (Math.abs(targetProgress - progress) > 0.002 || Math.abs(targetPointerX - pointerX) > 0.003 || Math.abs(targetPointerY - pointerY) > 0.003) {
      requestRender();
    }
  }

  function requestRender() {
    if (frameId || !active) return;
    frameId = window.requestAnimationFrame(render);
  }

  function handleContextLost(event) {
    event.preventDefault();
    contextLost = true;
    hero.classList.remove("is-live");
  }

  function handleContextRestored() {
    contextLost = false;
    resize();
    requestRender();
  }

  const resizeObserver = new ResizeObserver(resize);
  resizeObserver.observe(hero);
  const visibilityObserver = new IntersectionObserver((entries) => {
    active = entries.some((entry) => entry.isIntersecting);
    if (active) requestRender();
  }, { rootMargin: "40px" });
  visibilityObserver.observe(hero);
  window.addEventListener("scroll", updateScroll, { passive: true });
  hero.addEventListener("pointermove", updatePointer, { passive: true });
  window.addEventListener("resize", resize, { passive: true });
  document.addEventListener("visibilitychange", requestRender);
  canvas.addEventListener("webglcontextlost", handleContextLost);
  canvas.addEventListener("webglcontextrestored", handleContextRestored);

  resize();
  updateScroll();

  return {
    dispose() {
      active = false;
      if (frameId) window.cancelAnimationFrame(frameId);
      resizeObserver.disconnect();
      visibilityObserver.disconnect();
      window.removeEventListener("scroll", updateScroll);
      hero.removeEventListener("pointermove", updatePointer);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", requestRender);
      canvas.removeEventListener("webglcontextlost", handleContextLost);
      canvas.removeEventListener("webglcontextrestored", handleContextRestored);
      for (const resource of resources) resource.dispose();
      renderer.dispose();
      hero.classList.remove("is-live");
    }
  };
}
