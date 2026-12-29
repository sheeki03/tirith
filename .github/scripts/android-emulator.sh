#!/usr/bin/env bash
# Start an Android emulator with the Termux app and run scripts in the app.
#
#   android-emulator.sh start API_LEVEL TERMUX_APK
#   android-emulator.sh push FILE...               copy files to Termux's home
#   android-emulator.sh run SECONDS SCRIPT [ARG]   run a script from that home
#   android-emulator.sh log FILE                   save what Android logged
#
# `run` starts the script through Termux's own RUN_COMMAND service. `adb shell
# run-as` looks similar, but it runs outside the system-call filter that Android
# puts on every app, and in another SELinux domain. A call that kills a real app
# passes there.
set -eEuo pipefail
trap 'echo "::error::android-emulator.sh line $LINENO failed: $BASH_COMMAND"' ERR

sdk=${ANDROID_HOME:?}
adb="$sdk/platform-tools/adb"
# avdmanager and the emulator look in different places when XDG_CONFIG_HOME is
# set, as it is on hosted runners.
export ANDROID_AVD_HOME="$HOME/.android/avd"
app=com.termux
home=/data/data/$app/files/home
prefix=/data/data/$app/files/usr

# as_app COMMAND: Android 10 has no `test` program, so its shell runs the text.
as_app() {
  "$adb" shell run-as "$app" sh -c "'$1'"
}

wait_for() {
  local seconds=$1 what=$2
  shift 2
  local end=$((SECONDS + seconds))
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS >= end )); then
      echo "::error::timed out after ${seconds}s waiting for $what"
      "$@" || true
      return 1
    fi
    sleep 2
  done
}

booted() {
  [[ "$("$adb" shell getprop sys.boot_completed | tr -d '\r')" == 1 ]]
}

# Android 10 can close the root request as adbd restarts. Wait for a new
# shell to prove the service is ready, not for the request to return success.
root_adb_ready() {
  local uid
  uid=$(timeout 10 "$adb" shell id -u) || return 1
  if [[ ${uid%$'\r'} != 0 ]]; then
    timeout 10 "$adb" root
    return 1
  fi
  booted
}

unpackings() {
  "$adb" logcat -d | grep -c 'TermuxInstaller: Installing Termux bootstrap packages' || true
}

# Termux unpacks its files when it is opened first. Android sometimes restarts
# its window at that moment. Termux then unpacks a second time and deletes files
# of the first, so some are missing in the end.
unpack_termux() {
  local before
  before=$(unpackings)
  "$adb" shell pm grant "$app" android.permission.POST_NOTIFICATIONS 2>/dev/null || true
  "$adb" shell am start -W -n "$app/.app.TermuxActivity"
  wait_for 180 'Termux to unpack its files' as_app "test -x $prefix/bin/login" &&
    wait_for 60 'Termux to finish unpacking' as_app "test ! -e $prefix-staging" &&
    (( $(unpackings) == before + 1 ))
}

start() {
  local api=$1 apk=$2 attempt
  local image="system-images;android-$api;google_apis;x86_64"
  local manager="$sdk/cmdline-tools/latest/bin"
  test -w /dev/kvm || { echo '::error::/dev/kvm is not usable'; exit 1; }
  # `yes` ends with SIGPIPE once sdkmanager has read enough.
  { yes 2>/dev/null || true; } | "$manager/sdkmanager" --install emulator platform-tools "$image" >/dev/null
  mkdir -p "$ANDROID_AVD_HOME"
  echo no | "$manager/avdmanager" create avd --force --name tirith --package "$image" --device pixel_6
  printf 'disk.dataPartition.size=8G\nhw.ramSize=4096\n' >> "$ANDROID_AVD_HOME/tirith.avd/config.ini"
  "$sdk/emulator/emulator" -avd tirith -no-window -no-audio -no-boot-anim -no-snapshot \
    -no-metrics -gpu swiftshader_indirect -accel on -cores 4 >"$RUNNER_TEMP/emulator.log" 2>&1 &
  if ! wait_for 420 'Android to start' booted; then
    tail -n 50 "$RUNNER_TEMP/emulator.log"
    exit 1
  fi
  # Only the service that starts scripts in Termux needs a root adb. Nothing
  # that is tested runs as root.
  wait_for 60 'a root adb shell after restart' root_adb_ready

  "$adb" install -r -g "$apk"
  # Android 15 and later show a dialog for apps that target an old version.
  "$adb" shell setprop debug.wm.disable_deprecated_target_sdk_dialog 1 || true
  for attempt in 1 2 3; do
    if unpack_termux; then break; fi
    (( attempt < 3 )) || { echo '::error::Termux did not unpack its files'; exit 1; }
    echo 'Termux did not unpack its files completely. Starting over.'
    "$adb" shell pm clear "$app"
  done
  as_app "mkdir -p $home/.termux && echo allow-external-apps=true > $home/.termux/termux.properties"
  "$adb" shell getprop ro.build.fingerprint
}

push() {
  local file name
  for file in "$@"; do
    name=$(basename "$file")
    "$adb" push "$file" "/data/local/tmp/$name" >/dev/null
    "$adb" shell chmod 644 "/data/local/tmp/$name"
    as_app "cp /data/local/tmp/$name $home/$name"
    "$adb" shell rm "/data/local/tmp/$name"
  done
}

run() {
  local seconds=$1 script=$2
  shift 2
  local job="$home/.job" argument arguments=''
  for argument in "$@"; do
    [[ "$argument" =~ ^[A-Za-z0-9._/=:-]+$ ]] || { echo "::error::unsupported argument: $argument"; exit 2; }
    arguments+=" $argument"
  done
  as_app "rm -f $job.log $job.status"
  as_app "cat > $job.sh" <<JOB
cd "\$HOME"
bash "$home/$script"$arguments >"$job.log" 2>&1 </dev/null
echo \$? >"$job.status.new"
mv "$job.status.new" "$job.status"
JOB
  "$adb" shell am startservice -n "$app/.app.RunCommandService" -a "$app.RUN_COMMAND" \
    --es "$app.RUN_COMMAND_PATH" "$prefix/bin/bash" \
    --esa "$app.RUN_COMMAND_ARGUMENTS" "$job.sh" \
    --es "$app.RUN_COMMAND_WORKDIR" "$home" --ez "$app.RUN_COMMAND_BACKGROUND" true
  local finished=0
  wait_for "$seconds" "$script" as_app "test -e $job.status" || finished=$?
  as_app "cat $job.log" || true
  (( finished == 0 )) || exit 1
  local status
  status=$(as_app "cat $job.status" | tr -d '\r\n')
  echo "$script finished with status $status"
  [[ "$status" == 0 ]]
}

log() {
  # Without a running device adb would wait for one forever.
  timeout 60 "$adb" logcat -d -b all >"$1" || true
  # A system call that the app filter refuses, or an SELinux denial, explains
  # many failures that look random from inside the app.
  grep -aE 'SIGSYS|seccomp|avc: +denied.*(untrusted_app|tirith)|Fatal signal' "$1" | sort | uniq -c \
    | sort -rn | head -n 60 || true
}

command=${1:-}
[[ $# -gt 0 ]] && shift
case "$command" in
  start|push|run|log) "$command" "$@" ;;
  *) echo 'usage: android-emulator.sh start|push|run|log ...' >&2; exit 2 ;;
esac
