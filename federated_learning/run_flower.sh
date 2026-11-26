#!/usr/bin/env bash
# Start SHEN Flower federated learning server and three tenant clients.
# This script runs the server and three clients in background, waits for completion.

set -e
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR"

# Start server
python federated_learning/server.py &
SERVER_PID=$!

echo "Started Flower server (pid $SERVER_PID)"

# Small pause to ensure server is listening
sleep 2

# Start clients for each tenant
for TENANT_ID in T001 T002 T003; do
  SHEN_TENANT_ID=$TENANT_ID python federated_learning/flower_client.py &
  echo "Started client $TENANT_ID with pid $!"
done

# Wait for all background jobs to finish (server will exit after 3 rounds)
wait $SERVER_PID

echo "Flower federated learning run completed"
