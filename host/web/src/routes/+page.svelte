<script lang="ts">
  import { resolve } from "$app/paths";
  import Icon from "#web/components/Icon.svelte";
  import { modMaturity, type Manifest } from "#core/mod/manifest.ts";
  import { DISCORD_URL, REPO_URL, RUN_URL, SOURCE, VERSION } from "#web/site.ts";
  import { device, firmware } from "#core/contract.ts";
  import osdFonts from "../../../../mods/osd_fonts/screenshots/goggles-dji-atkinson-inav.png?url";
  import contours from "../../../../mods/background/assets/contours.jpg?url";
  import settings from "../../../../docs/images/settings-on-goggles.png?url";
  import aircraft from "../../../../mods/aircraft_list/screenshots/select-aircraft.png?url";

  // the hero's analog picture: shown once docs/images/analog.* exists (4:3, a frame of an analog flight)
  const analog = Object.values(import.meta.glob("../../../../docs/images/analog.{jpg,png,webp}",
    { eager: true, query: "?url", import: "default" }) as Record<string, string>)[0];

  const manifests = import.meta.glob("../../../../mods/*/mod.json", { eager: true, import: "default" }) as Record<string, Manifest>;
  const manifest = (id: string) => Object.entries(manifests).find(([path]) => path.includes(`/mods/${id}/`))?.[1];
  // the mods shown here, in this order, each with a picture taken on the goggles (none: a tile with its name)
  const showcase: { id: string; image?: string; alt?: string; contain?: boolean }[] = [
    { id: "analog" },
    { id: "pcdisplay" },
    { id: "osd_fonts", image: osdFonts, alt: "The flight overlay in three fonts", contain: true },
    { id: "background", image: contours, alt: "The Contours background" },
    { id: "sounds", image: settings, alt: "The tinkerglass settings, with Button sounds" },
    { id: "aircraft_list", image: aircraft, alt: "The Select Aircraft list" },
  ];
  const cards = showcase.flatMap((s) => {
    const m = manifest(s.id);
    return m ? [{ ...s, name: m.name, summary: m.summary, beta: modMaturity(m) === "beta" }] : [];
  });

  const safety: { title: string; text: string }[] = [
    { title: "What changes.", text: "On Goggles 3, automatic start uses two files in DJI's cache. Starting the control server over ADB or running mods at power-on puts SELinux in permissive mode until restart." },
    { title: "Back to the stock menu.", text: `The normal menu returns if the startup health check fails or the interface crashes ${device.limits.crash_max} times within ${device.limits.crash_window_s} seconds.` },
    { title: "Automatic start is optional.", text: `It pauses if ${device.limits.boot_attempts_max} starts in a row fail to reach the first successful health check. Later crashes don't count toward that limit.` },
    { title: "Remove mods anytime.", text: "Uninstall removes tinkerglass and lets you keep your settings for later." },
  ];
  // host/desktop/build.mjs names the files; a development build's are artifacts of its CI run
  const release = `${REPO_URL}/releases/latest`;
  const downloads = [
    { system: "Windows", files: [["tinkerglass-windows-x64.exe", "x64"]] },
    { system: "macOS", files: [["tinkerglass-macos-arm64.dmg", "Apple silicon"]] },
    { system: "Linux (AppImage)", files: [["tinkerglass-linux-x64.AppImage", "x64"]] },
    { system: "Debian, Ubuntu (.deb)", files: [["tinkerglass-linux-x64.deb", "x64"]] },
  ];
</script>

<svelte:head>
  <title>tinkerglass — mods for DJI Goggles 3</title>
  <meta name="description" content="Unlock your DJI Goggles 3: fly analog through their own radio, then add more mods from the browser." />
</svelte:head>

<section class="hero">
  <div class="wrap hero-in">
    <div class="copy">
      <span class="eyebrow">For DJI Goggles 3 · firmware {firmware.platforms.zv902.latest}</span>
      <h1>Unlock your goggles.</h1>
      <p class="lede">
        Fly analog with your DJI Goggles 3, through their own radio. No receiver module to buy. Then add
        more mods, like your computer's screen, custom OSD fonts or your own home screen picture. Everything
        can be removed anytime.
      </p>
      <div class="row cta">
        <a class="btn primary big" href={resolve("/app")}>Unlock my goggles</a>
        <a class="btn big" href={resolve("/mods")}>See all mods</a>
      </div>
      <p class="small muted">Chrome or Edge on a computer, Chrome on Android. Free and <a href={REPO_URL}>open source</a>.
        There is a <a href="#desktop">desktop app</a>, too.</p>
    </div>
    {#if analog}
      <figure class="shot">
        <img src={analog} alt="An analog flight seen in the goggles" />
        <figcaption class="small muted"><b>Analog FPV</b> · the goggles' own radio, all four antennas combined. Beta.</figcaption>
      </figure>
    {:else}
      <!-- placeholder until docs/images/analog.* exists -->
      <figure class="shot">
        <div class="placeholder" role="img" aria-label="Placeholder for an analog screenshot">
          <span>Analog screenshot</span>
          <span class="small">docs/images/analog.jpg · 4:3</span>
        </div>
        <figcaption class="small muted"><b>Analog FPV</b> · the goggles' own radio, all four antennas combined. Beta.</figcaption>
      </figure>
    {/if}
  </div>
</section>

<section class="wrap block">
  <div class="row between">
    <h2>Then add more mods</h2>
    <a class="more" href={resolve("/mods")}>All mods →</a>
  </div>
  <div class="cards">
    {#each cards as c (c.id)}
      <a class="mod" href={resolve("/mods")}>
        {#if c.image}
          <img class:contain={c.contain} src={c.image} alt={c.alt} loading="lazy" />
        {:else}
          <span class="tile" aria-hidden="true">{c.name}</span>
        {/if}
        <span class="body">
          <span class="name">{c.name}{#if c.beta}{" "}<span class="pill warn">Beta</span>{/if}</span>
          <span class="muted">{c.summary}</span>
        </span>
      </a>
    {/each}
  </div>
</section>

<section class="wrap block" id="desktop">
  <h2>Prefer an app?</h2>
  <p class="muted">The desktop app is the same tinkerglass in a window of its own: it works offline, connects when you plug the
    goggles in, and brings the <code>tg</code> command line tool.</p>
  {#if SOURCE === "official"}
    <div class="grid downloads">
      {#each downloads as d (d.system)}
        <div class="card download"><Icon name="download" size={20} /><span><strong>{d.system}</strong><br />
          {#each d.files as [file, note], i (file)}{i ? " · " : ""}<a href="{release}/download/{file}">{note}</a>{/each}</span></div>
      {/each}
    </div>
    <p class="small muted">The app is not signed yet. macOS: after the first try, allow it in System Settings → Privacy & Security → Open Anyway.
      Windows: More info → Run anyway. <a href={release}>All files and release notes</a></p>
  {:else}
    <p>The desktop apps of this development build ({VERSION}) are artifacts of {#if RUN_URL}<a href={RUN_URL}>its CI run</a>{:else}its CI run{/if};
      GitHub asks you to sign in to download them. <a href={release}>The latest release</a></p>
  {/if}
</section>

<section class="wrap block split">
  <div class="stack">
    <h2>Write your own mod</h2>
    <ol class="steps">
      <li><b>Start from the template.</b> <span class="muted">Copy <code>mods/template</code> to <code>mods-external/my_mod</code>. Set <code>id</code> to <code>my_mod</code> in <code>mod.json</code> and change <code>TG_MOD("template")</code> to <code>TG_MOD("my_mod")</code> in <code>template.c</code>.</span></li>
      <li><b>Add screenshots.</b> <span class="muted">Save pictures from the goggles in <code>screenshots/</code> and list their relative paths in the <code>images</code> array in <code>mod.json</code>.</span></li>
      <li><b>Try it on your goggles.</b> <span class="muted"><code>pnpm tg dev build --only=my_mod</code>, then <code>pnpm tg dev push --experimental --no-boot-start my_mod</code>. Review the changes and confirm at the prompt. A restart brings back the stock menu. Automatic start stays off until you turn it back on.</span></li>
      <li><b>Share it.</b> <span class="muted">Open a pull request, or tell us about it on Discord.</span></li>
    </ol>
    <a class="more" href="{REPO_URL}/blob/main/docs/mods.md">Writing a mod: docs/mods.md →</a>
  </div>
  <div class="stack">
    <h2>Built to be safe</h2>
    <ul class="safe">
      {#each safety as s (s.title)}<li><b>{s.title}</b> <span class="muted">{s.text}</span></li>{/each}
    </ul>
  </div>
</section>

<section class="wrap block">
  <div class="card flat community">
    <div class="stack">
      <h2>Join the community</h2>
      <p class="muted">Questions, ideas for the next mod, or something you built: talk to the people who make
        tinkerglass and use it. Found a bug? Open an issue on GitHub.</p>
    </div>
    <div class="row">
      <a class="btn primary" href={DISCORD_URL}>Join the Discord</a>
      <a class="btn" href={REPO_URL}>GitHub</a>
    </div>
  </div>
  <div class="note plain need">
    <b>What you need</b>
    <ul>
      <li>DJI Goggles 3 with firmware {firmware.platforms.zv902.latest} (do not update to 01.00.1700 yet). DJI Goggles N3: experimental, firmware 01.00.0900 only.</li>
      <li>Chrome or Edge on a computer, or Chrome on Android, and a USB-C cable. iPhone and iPad can't connect (iOS has no WebUSB).</li>
      <li>On Windows: the <a href="#desktop">desktop app</a> instead of a browser, and DJI Assistant 2 installed, whose USB driver it uses (or, as a fallback, WinUSB with <a href="https://zadig.akeo.ie">Zadig</a>)</li>
    </ul>
  </div>
  <p class="small muted">
    Enabling ADB is an unauthorized modification of your own device. It may void your warranty, and
    DJI's terms may allow them to act on your account. Use it only on goggles you own. The software
    comes without warranty.
  </p>
</section>

<style>
  .hero { border-bottom: 1px solid var(--line); }
  .hero-in { display: flex; flex-wrap: wrap; gap: 40px 56px; align-items: center; padding-block: 64px 56px; }
  .copy { flex: 1 1 420px; min-width: 0; display: grid; gap: 18px; }
  .copy h1 { font-size: clamp(40px, 6vw, 60px); line-height: 1.05; }
  .lede { font-size: 18px; color: var(--muted); line-height: 1.55; max-width: 40em; }
  .cta { gap: 12px; }
  /* analog video is 4:3; beside the text on a wide screen, under it on a narrow one */
  .shot { flex: 1 1 460px; min-width: 0; margin: 0; display: grid; gap: 10px; }
  .shot img { width: 100%; aspect-ratio: 4 / 3; object-fit: cover; border-radius: var(--r-sm); border: 1px solid var(--line); display: block; }
  .shot b { color: var(--ink); }
  .placeholder { aspect-ratio: 4 / 3; border-radius: var(--r-sm); border: 1px dashed var(--line-strong); background: var(--surface-2);
    display: grid; place-content: center; gap: 4px; text-align: center; color: var(--muted); font-weight: 650; }
  .block { padding-top: 56px; display: grid; gap: 20px; }
  .more { font-weight: 650; text-decoration: none; }
  .more:hover { text-decoration: underline; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr)); gap: 16px; }
  .mod { display: flex; flex-direction: column; background: var(--surface); border: 1px solid var(--line); border-radius: var(--r);
    overflow: hidden; color: var(--ink); text-decoration: none; transition: border-color 0.15s; }
  .mod:hover { border-color: var(--line-strong); }
  .mod img, .tile { width: 100%; aspect-ratio: 16 / 9; object-fit: cover; display: block; border-bottom: 1px solid var(--line); }
  .mod img.contain { object-fit: contain; background: #000; }
  .tile { display: grid; place-items: center; background: var(--surface-2); color: var(--muted); font-size: 22px; font-weight: 700; }
  .body { display: grid; gap: 6px; padding: 16px 18px 18px; }
  .name { font-size: 17px; font-weight: 680; }
  .downloads { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr)); }
  .download { display: flex; gap: 14px; align-items: center; }
  .split { grid-template-columns: repeat(auto-fit, minmax(min(420px, 100%), 1fr)); gap: 40px 64px; padding-top: 64px; align-items: start; }
  .steps { margin: 0; padding-left: 22px; display: grid; gap: 10px; }
  .safe { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--line); }
  .safe li { padding: 12px 0; border-bottom: 1px solid var(--line); }
  .community { display: flex; flex-wrap: wrap; gap: 20px 32px; align-items: center; justify-content: space-between; padding: 28px 32px; }
  .community .stack { flex: 1 1 380px; gap: 8px; }
  .community p { max-width: 60ch; }
  .need ul { margin: 0; padding-left: 18px; display: grid; gap: 6px; }
  @media (max-width: 800px) {
    .hero-in { padding-block: 36px 28px; gap: 28px; }
    .block { padding-top: 40px; }
    .community { padding: 22px 20px; }
  }
</style>
