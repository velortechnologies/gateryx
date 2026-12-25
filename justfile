all:
  cargo run --bin gateryx-server -F server --release -- -c ./t/config.toml

check:
  cargo fmt --check
  clippy
  clippy -F server
  cargo audit --deny warnings
  cd system && npm audit --include=dev --audit-level=low
  cd auth && npm audit --include=dev --audit-level=low

auth-web:
  cd auth && npm ci && npm run build

system-web:
  cd system && npm ci && npm run build

release:
  rci x gateryx-release
