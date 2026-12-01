#!/usr/bin/env node
// @ts-check
/**
 * Deterministic, idempotent post-`tauri android init` patch script for QENC.
 *
 * Runs in Phase 5 CI right after `npx tauri android init --ci` and:
 *   1. Enforces minSdk = 24 (Android 7.0), compileSdk = 36, targetSdk = 36 (Android 16)
 *      in the APP module's build.gradle.kts.
 *   2. Injects an env-driven release `signingConfig` reading:
 *        QENC_KEYSTORE_PATH, QENC_KEYSTORE_PASSWORD, QENC_KEY_ALIAS, QENC_KEY_PASSWORD
 *      when those vars are present; falls back cleanly (debug/unsigned) otherwise.
 *   3. Floors every `com.android.library` SUBPROJECT to compileSdk 36 in the ROOT
 *      build.gradle.kts, so AAR dependencies built against a newer AGP
 *      (e.g. `tauri-plugin-android-fs` -> `:tauri-plugin-android-fs:checkReleaseAarMetadata`)
 *      do not fail with "compileSdk = 34 is less than the version used by :tauri-android".
 *   4. Ensures `android:enableOnBackInvokedCallback="true"` in AndroidManifest.xml
 *      for Android 13-16 predictive-back compatibility.
 *
 * Pure Node (no npm dependencies). Fails loudly with clear diagnostics if an
 * expected Gradle/Manifest file is missing.
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MIN_SDK = 24;
const COMPILE_SDK = 36;
const TARGET_SDK = 36;
const MARKER = '// >>> QENC_ANDROID_PATCH >>>';
const MARKER_END = '// <<< QENC_ANDROID_PATCH <<<';
// Markers for the ROOT build.gradle.kts subproject floor (see step 3 above).
const ROOT_MARKER = '// QENC_SUBPROJECT_COMPILE_SDK_PATCH';
const ROOT_MARKER_END = '// QENC_SUBPROJECT_COMPILE_SDK_PATCH_END';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const androidRootDir = join(scriptDir, '..', 'src-tauri', 'gen', 'android');
const androidAppDir = join(androidRootDir, 'app');

function fail(message) {
  console.error(`patch-android-project: ${message}`);
  process.exit(1);
}

function locateFiles() {
  const gradle = join(androidAppDir, 'build.gradle.kts');
  const rootGradle = join(androidRootDir, 'build.gradle.kts');
  const manifestCandidates = [
    join(androidAppDir, 'src', 'main', 'AndroidManifest.xml'),
    join(androidAppDir, 'src', 'main', 'AndroidManifest'),
  ];

  const manifest = manifestCandidates.find((p) => existsSync(p));

  if (!existsSync(gradle)) {
    fail(
      `could not find app build.gradle.kts under src-tauri/gen/android/app/. ` +
        `Did 'npx tauri android init --ci' run before this script?`
    );
  }
  if (!existsSync(rootGradle)) {
    fail(
      `could not find the ROOT build.gradle.kts under src-tauri/gen/android/. ` +
        `Did 'npx tauri android init --ci' run before this script?`
    );
  }
  if (!manifest) {
    fail(
      `could not find AndroidManifest.xml under src-tauri/gen/android/app/src/main/. ` +
        `Did 'npx tauri android init --ci' run before this script?`
    );
  }
  return { gradle, rootGradle, manifest };
}

/**
 * Idempotently rewrite a Gradle Kotlin DSL scalar, replacing the ENTIRE line.
 *
 * Tauri CLI 2.12.x emits both plain (`compileSdk = 35`) and parenthesized forms
 * (`minSdk = tauriProperties.getProperty("tauri.android.minSdk", "24").toInt()`
 * and even `compileSdk(36)`). Matching the whole line up to the newline keeps
 * whatever expression form the template used from leaking into the output —
 * the previous partial-line regex left stray `)` characters
 * (`compileSdk = 36)`) which broke Kotlin DSL compilation under Gradle 9.6.1 /
 * AGP 9.3.1.
 */
function replaceGradleScalar(src, key, value) {
  const re = new RegExp(`^([ \\t]*)${key}\\b[^\\r\\n]*(\\r?)$`, 'gm');
  let found = false;
  const out = src.replace(re, (_m, indent, cr) => {
    found = true;
    return `${indent}${key} = ${value}${cr}`;
  });
  return { out, found };
}

function patchGradle(original) {
  let src = original;
  if (src.includes(MARKER)) {
    // Already patched: strip our previous block so re-runs stay idempotent.
    // The leading `\n?` matters: without it each re-run would leave one extra
    // blank line behind and the file would grow on every invocation.
    src = src.replace(new RegExp(`\\n?${MARKER}[\\s\\S]*?${MARKER_END}\\n?`, 'm'), '');
  }

  for (const [key, val] of [
    ['minSdk', MIN_SDK],
    ['targetSdk', TARGET_SDK],
    ['compileSdk', COMPILE_SDK],
  ]) {
    const { out, found } = replaceGradleScalar(src, key, val);
    src = out;
    if (!found) console.warn(`patch-android-project: note: '${key}' scalar not found in template; leaving it to tauri.properties.`);
  }

  // Inject the signing config block idempotently.
  // Gradle's signingConfig handles BOTH `.jks` (JKS) and `.p12`/PKCS12 keystores
  // transparently via storeFile/storePassword/keyAlias/keyPassword. minSdk=24,
  // compileSdk=36 and targetSdk=36 align with the `platforms;android-36` +
  // `build-tools;36.0.0` installed by the release workflow.
  //
  // Kotlin DSL notes (Gradle 9.6.1 / AGP 9.x):
  //   * `maybeCreate("release").apply { ... }`, NOT `maybeCreate("release") { ... }`.
  //     `NamedDomainObjectContainer.maybeCreate(name: String)` has NO trailing-lambda
  //     overload (unlike `create(name) { ... }`), so a trailing lambda is a hard
  //     compile error: "Too many arguments for 'fun maybeCreate(name: String)".
  //     `.apply { }` is the Kotlin-idiomatic way to configure the returned element.
  //   * `maybeCreate` (not `create`) so the block is safe even when the generated
  //     template already declares a `release` signing config (it reconfigures the
  //     existing one instead of throwing "already exists"). This is why we inject
  //     unconditionally: the env-driven signing must be wired whatever template
  //     variant `tauri android init` produced.
  //   * Locals have distinct names from the DSL properties they assign
  //     (`keyAlias = keyAlias` would shadow and silently no-op).
  //   * Every env var is null-checked so a partial secret set degrades to the
  //     unsigned/debug build instead of throwing a configuration error, and so
  //     `file(releaseKeystorePath)` / `storePassword = ...` smart-cast to
  //     non-null types (`File` / `String`) and compile cleanly.
  //   * `buildTypes.getByName("release") { ... }` — Gradle Kotlin DSL DOES provide
  //     a trailing-lambda `getByName` for named domain object containers, so this
  //     form is correct as-is.
  //   * A second top-level `android { }` block is legal Kotlin DSL: it
  //     configures the same AGP extension instance.
  {
    const signing = `
${MARKER}
android {
    signingConfigs {
        maybeCreate("release").apply {
            val releaseKeystorePath = System.getenv("QENC_KEYSTORE_PATH")
            val releaseKeystorePassword = System.getenv("QENC_KEYSTORE_PASSWORD")
            val releaseKeyAlias = System.getenv("QENC_KEY_ALIAS")
            val releaseKeyPassword = System.getenv("QENC_KEY_PASSWORD")
            if (
                releaseKeystorePath != null &&
                releaseKeystorePassword != null &&
                releaseKeyAlias != null &&
                releaseKeyPassword != null
            ) {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }
    buildTypes {
        getByName("release") {
            signingConfig = signingConfigs.getByName("release")
        }
    }
}
${MARKER_END}
`;
    src += signing;
  }

  return src;
}

/**
 * Idempotently injects a compileSdk floor for every Android library subproject
 * into the ROOT build.gradle.kts.
 *
 * Why this exists: `tauri-plugin-android-fs` (like every AGP 9-era Rust Android
 * plugin) is built against AGP with compileSdk 36, while the Tauri template's
 * root project pins subprojects to 34. Gradle then aborts the whole build during
 * metadata verification:
 *
 *   > Failed to query the value of task ':tauri-plugin-android-fs:checkReleaseAarMetadata'
 *     ... compileSdk = 34 is less than the version used by :tauri-android (36)
 *
 * Patching only the app module cannot fix this: the check runs per-subproject,
 * on the plugin's own AAR. A `subprojects { ... }` block in the ROOT script
 * applies to every library module, however deeply it transpiles through the
 * Gradle configuration phase, so this one injection covers the app module AND
 * every Rust-backed Android plugin.
 *
 * Idempotency uses the SAME strip pattern as the app-module patch: the leading
 * `\n?` consumes the blank line that precedes the marker, so re-running never
 * grows the file and never accumulates blank lines.
 */
function patchRootGradle(original) {
  let src = original;
  // Strip a previous copy before re-injecting (keeps the file byte-stable
  // across repeated runs in CI and on the developer's machine).
  src = src.replace(new RegExp(`\\n?${ROOT_MARKER}[\\s\\S]*?${ROOT_MARKER_END}\\n?`, 'm'), '');

  const block = `
${ROOT_MARKER}
subprojects {
    plugins.withId("com.android.library") {
        extensions.findByType(com.android.build.api.variant.LibraryAndroidComponentsExtension::class.java)?.finalizeDsl { ext ->
            if ((ext.compileSdk ?: 0) < ${COMPILE_SDK}) {
                ext.compileSdk = ${COMPILE_SDK}
            }
        }
    }
}
${ROOT_MARKER_END}
`;
  src += block;
  return src;
}

function patchManifest(original) {
  let src = original;
  if (src.includes('android:enableOnBackInvokedCallback')) {
    return src;
  }
  // Add the attribute to <application ...> if present, otherwise to <activity ...>, else <manifest ...>.
  if (/<application[\s>]/.test(src)) {
    src = src.replace(/<application(\s)/, '<application android:enableOnBackInvokedCallback="true"$1');
    if (!src.includes('android:enableOnBackInvokedCallback')) {
      // <application> with no attributes yet
      src = src.replace(/<application>/, '<application android:enableOnBackInvokedCallback="true">');
    }
    return src;
  }
  if (/<activity[\s>]/.test(src)) {
    src = src.replace(/<activity(\s)/, '<activity android:enableOnBackInvokedCallback="true"$1');
    return src;
  }
  if (/<manifest[\s>]/.test(src)) {
    src = src.replace(/<manifest(\s)/, '<manifest android:enableOnBackInvokedCallback="true"$1');
    return src;
  }
  console.warn('patch-android-project: note: no <application>/<activity>/<manifest> tag found; manifest left unchanged.');
  return src;
}

// Android 8-16 adaptive icon background: swap Tauri's default #FFFFFF for
// QENC's obsidian base so the mask blends with the dark theme (no white ring).
const ICON_BG_FILE = 'src/main/res/values/ic_launcher_background.xml';

function patchIconBackground() {
  const p = join(androidAppDir, ICON_BG_FILE);
  if (!existsSync(p)) {
    console.log(`patch-android-project: ${ICON_BG_FILE} not found (skipping icon background patch).`);
    return;
  }
  const src = readFileSync(p, 'utf8');
  const patched = src.replace(
    /(ic_launcher_background">)#[0-9A-Fa-f]{3,8}(<\/color>)/g,
    `$1#090d12$2`
  );
  if (patched !== src) {
    writeFileSync(p, patched);
    console.log(`patch-android-project: patched ${ICON_BG_FILE} -> #090d12`);
  } else {
    console.log(`patch-android-project: ${ICON_BG_FILE} already dark.`);
  }
}

function main() {
  const { gradle, rootGradle, manifest } = locateFiles();

  const gradleSrc = readFileSync(gradle, 'utf8');
  const patchedGradle = patchGradle(gradleSrc);
  if (patchedGradle !== gradleSrc) {
    writeFileSync(gradle, patchedGradle);
    console.log(`patch-android-project: patched ${gradle}`);
  } else {
    console.log(`patch-android-project: ${gradle} already up to date`);
  }

  const rootGradleSrc = readFileSync(rootGradle, 'utf8');
  const patchedRootGradle = patchRootGradle(rootGradleSrc);
  if (patchedRootGradle !== rootGradleSrc) {
    writeFileSync(rootGradle, patchedRootGradle);
    console.log(`patch-android-project: patched ${rootGradle} (subproject compileSdk floor)`);
  } else {
    console.log(`patch-android-project: ${rootGradle} already up to date (subproject compileSdk floor)`);
  }

  const manifestSrc = readFileSync(manifest, 'utf8');
  const patchedManifest = patchManifest(manifestSrc);
  if (patchedManifest !== manifestSrc) {
    writeFileSync(manifest, patchedManifest);
    console.log(`patch-android-project: patched ${manifest}`);
  } else {
    console.log(`patch-android-project: ${manifest} already up to date`);
  }

  // Adaptive icon background (Android 8-16) -> dark theme.
  patchIconBackground();

  const signingConfigured =
    Boolean(process.env.QENC_KEYSTORE_PATH) &&
    Boolean(process.env.QENC_KEYSTORE_PASSWORD) &&
    Boolean(process.env.QENC_KEY_ALIAS) &&
    Boolean(process.env.QENC_KEY_PASSWORD);
  console.log(
    `patch-android-project: SDK floors -> minSdk=${MIN_SDK}, compileSdk=${COMPILE_SDK}, targetSdk=${TARGET_SDK}; ` +
      `library subprojects also floored to compileSdk=${COMPILE_SDK} in the ROOT build.gradle.kts; ` +
      `release signing ${signingConfigured ? 'ENABLED' : 'NOT configured (falls back to debug/unsigned)'}.`
  );
}

main();