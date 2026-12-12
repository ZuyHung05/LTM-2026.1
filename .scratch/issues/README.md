# DAG ticket Hưng ngày 5–10

Checklist được tick riêng theo bằng chứng Linux/core; các gate tích hợp thật vẫn mở. Đánh số theo thứ tự topo; cạnh A → B nghĩa B cần kết quả A. Không được hiểu thứ tự ngày là bằng chứng công việc đã xong. Xem [spec](../HUNG_DAYS5_10_SPEC.md) và [báo cáo](../../REPORT_HUNG_DAYS5_10.md).

| Ticket | Phạm vi | Blocking predecessors |
|---|---|---|
| [01](01-baseline-fixtures.md) | Chốt baseline và bộ fixture thay phụ thuộc Hoàng | — |
| [02](02-tree-locks.md) | Snapshot cây và bảo vệ lock/reservation theo subtree | 01 |
| [03](03-recursive-delete-move.md) | DELETE toàn cây và hoàn thiện RENAME/MOVE thư mục | 02 |
| [04](04-recursive-copy.md) | COPY thư mục theo job 64 KiB và publish cây hoàn chỉnh | 02 |
| [05](05-search-shared-public.md) | SEARCH và LIST_SHARED/LIST_PUBLIC có paging theo ACL | 01 |
| [06](06-db-file-errors.md) | Sửa lỗi bắt buộc DB/file còn lại sau ngày 1–4 | 03, 04, 05 |
| [07](07-audit-completion.md) | Hoàn thiện audit cho auth, CRUD, search và job | 03, 04, 05 |
| [08](08-acl-integration.md) | Kiểm và sửa ACL nhất quán mọi CRUD/search | 06, 07 |
| [09](09-transfer-hooks.md) | Nối hooks core với stub transfer có thể thay riêng | 08 |
| [10](10-network-multiclient.md) | T01–T03: multi-client, slow reader và malformed frames | 09 |
| [11](11-race-acl-audit.md) | T08–T12: race, cycle, rollback và audit | 10 |
| [12](12-real-integration-30gb.md) | Hỗ trợ nghiệm thu tích hợp thật và đo 30 GB | 11, H-ACL, H-TRANSFER, H-FOLDER, H-WEB |
| [13](13-docs-linux-rehearsal.md) | README, protocol, sơ đồ và báo cáo Linux | 11, 12 (cổng đóng) |
| [14](14-regression-release.md) | Regression, chốt tài liệu và đóng gói ngày 10 | 12, 13 |

```mermaid
flowchart TD
  T01[01 Baseline và fixture] --> T02[02 Tree và locks]
  T01 --> T05[05 Search và views]
  T02 --> T03[03 Recursive DELETE MOVE]
  T02 --> T04[04 Recursive COPY]
  T03 --> T06[06 DB và file errors]
  T04 --> T06
  T05 --> T06
  T03 --> T07[07 Audit]
  T04 --> T07
  T05 --> T07
  T06 --> T08[08 ACL integration]
  T07 --> T08
  T08 --> T09[09 Transfer hooks]
  T09 --> T10[10 Network stress]
  T10 --> T11[11 Race và regression]
  T11 --> T12[12 Real integration và 30 GB]
  T11 --> T13[13 Docs Linux rehearsal]
  H[H-ACL / H-TRANSFER / H-FOLDER / H-WEB] --> T12
  T12 -->|Cổng đóng đầy đủ| T13
  T12 --> T14[14 Regression và release]
  T13 --> T14
```

09 được triển khai bằng stub trước; real sub-gate cần H-TRANSFER/H-ACL. 08 có sub-gate H-ACL. 12 không đóng bằng fixture. 13 có thể bắt đầu tài liệu/clean build sau 11, nhưng đóng nghiệm thu đầy đủ cần 12. Không có chu trình: 12 không phụ thuộc 13. Ticket 14 chỉ hoàn tất khi tất cả gate thật đạt.

Fixture/stub được đánh dấu `// TODO(Hoang): temporary stub`, không thay đổi người sở hữu tính năng. Chỉ tick AC đã có evidence; report ghi phần chưa đạt khi cổng nghiệm thu còn blocked.
