flowchart TB
  %% ===== Layers =====
  subgraph L0[Client Layer]
    U1[FinPay App (iOS/Android/Web)\n• Onboarding/KYC • Payments • History]
    U2[Merchant Portal (Web)\n• Tạo yêu cầu • Đối soát • Quản trị người dùng]
  end

  subgraph L1[Edge & Entry]
    CDN[CDN / DDoS]
    WAF[WAF]
    LB[Load Balancer]
    APIGW[API Gateway\n• JWT • Rate Limit • Key Rotation]
  end

  subgraph L2[Services]
    subgraph S1[Auth & Access]
      SSO[SSO/OIDC]
      RBAC[RBAC/MFA]
      TOK[Session & Token Service]
    end

    subgraph S2[Payment Services]
      PAY[Payment Core/Orchestrator]
      LED[Ledger & Settlement]
      NOTI[Notification/Receipt]
    end

    subgraph S3[Risk / KYC / AML]
      IDV[Identity Verification]
      FRAUD[Fraud Scoring/Rules]
      SAN[Sanctions/Watchlist]
    end
  end

  subgraph L3[Data Layer]
    DB[(Relational DB\nPostgreSQL/SQL Server\nPII & Transactions)]
    REPL[(Read Replica / Analytics Store)]
    OBJ[(Encrypted Object Storage\nKYC docs, invoices)]
    BAK[(Encrypted Backup/Snapshot)]
  end

  subgraph L4[Security & Ops]
    subgraph SEC[Security Services]
      KMS[KMS/HSM – Key Management & Rotation]
      SECR[Secrets Manager – API/DB Credentials]
    end
    subgraph OPS[Observability & Ops]
      LOG[Centralized Logging / SIEM / Audit]
      MON[Monitoring & Alerting (SLO/SLI)]
      IRDR[Runbooks / IR / DR / BCP]
    end
  end

  %% ===== Flows =====
  U1 --> CDN --> WAF --> LB --> APIGW
  U2 --> CDN --> WAF --> LB --> APIGW

  APIGW --> SSO
  APIGW --> PAY
  APIGW --> IDV

  SSO --> DB
  PAY --> DB
  IDV --> DB
  PAY --> OBJ
  IDV --> OBJ
  OBJ --> BAK
  DB --> REPL
  DB --> BAK

  %% ===== Controls / Context (notes) =====
  classDef note fill:#f5f5f5,stroke:#bbb,color:#333,stroke-width:1px;
  CTX[[Cloud VPC: Public (CDN/WAF/LB) • Private (API/Services/DB)\nSubnets • Security Groups • Autoscaling • Multi-AZ]]:::note
