if [ -n "$PS1" ] && [ "$(id -u)" -ge 1000 ] 2>/dev/null; then
  echo "HarborBox host | Your sites: ~/sites/ | Manage apps: site list"
fi
