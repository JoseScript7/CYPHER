# PROBE — Enterprise Microservices Architecture Strategy

To elevate PROBE from a localized hackathon prototype to an enterprise-grade, highly scalable Network Detection & Response (NDR) platform (comparable to ExtraHop, Darktrace, or Vectra AI), the monolithic implementation must be decomposed into a **Microservices Architecture**. 

This allows individual components to scale independently, handle massive throughput (10s of Gbps), and maintain stateful analysis across distributed networks.

---

## 📂 Production Folder Structure

```
CYPHER/
├── services/
│   ├── sensor-service/          # Layer 1: High-speed packet & flow capture
│   │   ├── src/
│   │   │   ├── capture.py       # AF_PACKET / eBPF raw socket capture
│   │   │   ├── flow_builder.py  # Converts raw packets into stateful flows
│   │   │   └── publisher.py     # Publishes optimized flows to Kafka
│   │   └── Dockerfile
│   │
│   ├── identity-service/        # Layer 2 & 3: Fingerprinting & Attribution Graph
│   │   ├── src/
│   │   │   ├── fingerprint.py   # OS/Device classification
│   │   │   ├── nat_tracker.py   # Maps external IPs to internal devices
│   │   │   ├── graph_model.py   # Attribution Graph (NetworkX/Neo4j)
│   │   │   └── consumer.py      # Reads flows, attaches metadata, publishes enriched-flows
│   │   └── Dockerfile
│   │
│   ├── detection-engine/        # Layer 4: Stream Processing & Behavior Analysis
│   │   ├── src/
│   │   │   ├── stream_processor/# Flink/Kafka Streams for time-windowed state
│   │   │   ├── mitre_mapper.py  # Maps behavior to ATT&CK TTPs
│   │   │   ├── anomaly_ml.py    # Isolation Forest / Autoencoder models
│   │   │   └── alert_gen.py     # Generates alerts to Kafka 'alerts' topic
│   │   └── Dockerfile
│   │
│   ├── investigation-service/   # DFIR: Timeline & Incident Reconstruction
│   │   ├── src/
│   │   │   ├── timeline.py      # Incident timeline builder
│   │   │   ├── sessions.py      # Session reconstructor
│   │   │   └── case_manager.py  # Groups alerts into Investigation Cases
│   │   └── Dockerfile
│   │
│   ├── active-defense-service/  # Layer 5: Response & Blocking actions
│   │   ├── src/
│   │   │   ├── queue_worker.py  # Consumes from async 'defense-actions' topic
│   │   │   └── firewall_api.py  # Palo Alto / Fortinet / iptables integration
│   │   └── Dockerfile
│   │
│   └── api-gateway/             # Main GraphQL / REST Gateway 
│       ├── src/
│       │   ├── auth.py          # JWT, RBAC (Admin, Analyst, Responder)
│       │   └── server.js        # Node.js/Express or FastAPI routers
│       └── Dockerfile
│
├── storage/                     # Persistent State & Data Lakes
│   ├── redis/                   # Fast state: Device Registry, NAT mappings
│   ├── elasticsearch/           # Alert Store & Investigation Data Lake
│   └── timescaledb/             # Time-series metrics and flow history
│
├── observability/               # Production Readiness Monitoring
│   ├── prometheus/              # Metrics (packets/sec, sensor CPU)
│   └── opentelemetry/           # Distributed tracing across services
│
├── frontend-dashboard/          # The UI React/Vue/Vanilla dashboard
│   ├── src/
│   └── Dockerfile
│
└── infrastructure/              # Infrastructure as Code (IaC)
    ├── kubernetes/
    │   ├── helm-charts/         # Scalable deployments
    │   └── hpa.yaml             # Horizontal Pod Autoscaling (e.g. sensor replicas)
    └── kafka-config/            # Topics: raw-flows, enriched-flows, alerts, defense-actions
```

---

## 🛠 Complete Pipeline Data Flow

1. **Sensor Service** sits at the edge/switch span port, captures raw packets, converts them into **Flows** (IP, Protocol, Bytes, Duration) using `flow_builder`, and streams them to Kafka (`raw-flows` topic).
2. **Identity Service** consumes `raw-flows`, attaches device metadata (OS, Vendor), persists session mapping to **Redis**, builds the **Attribution Graph**, and pushes to `enriched-flows`.
3. **Detection Engine** consumes `enriched-flows` using stateful stream processing (e.g., tracking a 10-second sliding window for port scans), maps anomalous logic to MITRE TTPs, and outputs to the `alerts` topic.
4. **Investigation Service** consumes alerts and flow history, correlates them in **Elasticsearch** (Data Lake), and reconstructs the attack timeline and multi-hop attack paths.
5. **API Gateway** subscribes to the outputs and serves them securely via JWT/RBAC to the **SOC Dashboard**.
6. **Active Defense**: SOC Analyst clicks "Block", API Gateway pushes to the asynchronous `defense-actions` Kafka topic, ensuring reliable, replayable execution by the Active Defense Service.

---

## 🎓 Hackathon Pitch Summary (Keep It Simple)

While the full enterprise stack runs on Kafka, Flink, and Kubernetes, the core genius of the system can be explained simply to judges as a 5-step pipeline:

**Sensor → Identity → Detection → Investigation → Response**

1. **Sensor:** Captures raw network flows instantly.
2. **Identity:** Unmasks NAT and fingerprints the real physical device.
3. **Detection:** Identifies the MITRE ATT&CK technique being used.
4. **Investigation:** Correlates the alerts into a single Attack Timeline.
5. **Response:** Automatically severs the connection at the firewall.
