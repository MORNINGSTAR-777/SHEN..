# Flower Integration Guide — Updated Architecture

Use Flower's current PyTorch quickstart / Simulation Engine as the starting point. The Flower API evolves, so generate the initial Flower App from the current official quickstart rather than copying a stale client/server API snippet.

Suggested start:

```bash
flwr new @flwrlabs/quickstart-pytorch
```

Then adapt the generated app:

1. Move the shared MLP implementation to or import it from `ml/model.py`.
2. Define a fixed dataset partition per tenant client.
3. Use the same feature schema from `ml/features.py` for every client.
4. Keep each client training dataset local to that client process.
5. Configure FedAvg and start with three logical clients.
6. Save the aggregated global parameters as a versioned checkpoint.
7. Record round metrics in the central metadata database without uploading raw rows.

The scaffold does not include a completed Flower App; the generated quickstart must be adapted and tested with your data.

Official docs: https://flower.ai/docs/framework/
