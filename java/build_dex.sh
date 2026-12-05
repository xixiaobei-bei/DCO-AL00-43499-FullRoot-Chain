#!/usr/bin/env bash
# Compile IpsecBridge.java -> assets/IpsecBridge.dex (runs under app_process).
# Cross-platform: works on Linux/WSL build boxes and Windows Git Bash.
#
# Needs: a JDK (javac + java), android.jar and d8.jar. They are discovered in
# this order (first hit wins):
#   ANDROID_JAR / D8_JAR env vars
#   $ANDROID_HOME or $ANDROID_SDK_ROOT standard SDK layout
#   $HOME/Android/Sdk
# d8 is always invoked as `java -cp d8.jar com.android.tools.r8.D8`, which is
# what the official wrappers do internally - identical on both OSes.
set -eu
cd "$(dirname "$0")"

JAVAC="${JAVAC:-javac}"
JAVA="${JAVA:-java}"

# --- locate android.jar ----------------------------------------------------
find_android_jar() {
  if [ -n "${ANDROID_JAR:-}" ] && [ -f "$ANDROID_JAR" ]; then echo "$ANDROID_JAR"; return; fi
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk"; do
    [ -n "$sdk" ] || continue
    # newest platform wins
    for j in $(ls -d "$sdk"/platforms/android-*/android.jar 2>/dev/null | sort -Vr); do echo "$j"; return; done
    [ -f "$sdk/android.jar" ] && { echo "$sdk/android.jar"; return; }
  done
  return 1
}

# --- locate d8.jar ---------------------------------------------------------
find_d8_jar() {
  if [ -n "${D8_JAR:-}" ] && [ -f "$D8_JAR" ]; then echo "$D8_JAR"; return; fi
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk"; do
    [ -n "$sdk" ] || continue
    for j in $(ls -d "$sdk"/build-tools/*/lib/d8.jar 2>/dev/null | sort -Vr); do echo "$j"; return; done
    [ -f "$sdk/d8.jar" ] && { echo "$sdk/d8.jar"; return; }
  done
  return 1
}

ANDROID_JAR="$(find_android_jar)" || { echo "ERROR: android.jar not found; set ANDROID_JAR" >&2; exit 1; }
D8_JAR="$(find_d8_jar)"           || { echo "ERROR: d8.jar not found; set D8_JAR" >&2; exit 1; }
echo "android.jar : $ANDROID_JAR"
echo "d8.jar      : $D8_JAR"

OUT=../assets/IpsecBridge.dex
TMP=.classes
rm -rf "$TMP" 2>/dev/null || true
mkdir -p "$TMP"

# -bootclasspath is only accepted with -source/-target 8 (JDK 21 rule).
"$JAVAC" -source 8 -target 8 -Xlint:-options \
    -bootclasspath "$ANDROID_JAR" -d "$TMP" IpsecBridge.java

find "$TMP" -name '*.class' | sed 's#^#./#' > "$TMP/list.txt"
"$JAVA" -Xmx1024m -cp "$D8_JAR" com.android.tools.r8.D8 \
    --lib "$ANDROID_JAR" --min-api 28 --output .. @"$TMP/list.txt"
mv -f ../classes.dex "$OUT"

rm -rf "$TMP" 2>/dev/null || true
echo "built $OUT"
sha256sum "$OUT"
