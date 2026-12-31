  # shellcheck shell=sh
  if command -v systemctl > /dev/null; then
    systemctl --no-reload enable malyx-guard.service || :
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload || :
      systemctl start malyx-guard.service || :
    fi
  fi
