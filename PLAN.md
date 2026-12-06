# SecureNote: Kế hoạch 17 ngày theo giai đoạn

Đồ án 2, môn Nhập môn mã hóa mật mã. Nhóm 2 người: **A** (server) và **B** (client + crypto).

- Bắt đầu: 05/12/2026. Còn 17 ngày, giả định hạn nộp **22/12/2026** (cần kiểm tra lại giờ nộp chính xác trên Moodle).
- Mục tiêu nộp sớm vào **21/12**, ngày 22/12 chỉ để dự phòng.
- Phần nào không biên dịch được hoặc lỗi thì không có điểm, nên mọi mốc đều kết thúc bằng việc chạy thử thật.

## 1. Tổng quan các giai đoạn

| Giai đoạn | Ngày | Mục tiêu | Mốc kiểm tra cuối giai đoạn |
|---|---|---|---|
| **P0. Nền tảng** | 05-06/12 | Chốt thiết kế, dọn repo, cùng môi trường | Họp xong, `DECISIONS.md` điền đủ |
| **P1. Xác thực và crypto** | 07-09/12 | Đăng ký, đăng nhập, AES-GCM | **M1** (09/12): client thật đăng nhập vào server thật; test AES-GCM pass |
| **P2. Ghi chú và chia sẻ link** | 10-14/12 | Upload, list, tải, xóa, share có hết hạn, thu hồi | **M2** (14/12): chạy end-to-end upload, share, mở link, hết hạn, thu hồi |
| **P3. E2EE, dọn dẹp, test** | 15-18/12 | X25519, dọn dữ liệu hết hạn, đủ test | **M3** (18/12): đóng băng tính năng (feature freeze), `go test ./...` pass |
| **P4. Báo cáo và nộp** | 19-22/12 | Hoàn thiện báo cáo, README, đóng gói | Nộp bài (mục tiêu xong trước 21/12) |

Sơ đồ và báo cáo được viết dần từ P2, không dồn đến P4.

## 2. P0: Nền tảng (05-06/12)

| Việc | Ai | Xong |
|---|---|---|
| Họp theo `DECISIONS.md`: chốt API, KDF bọc khóa, nơi lưu khóa riêng X25519 | Cả hai | [ ] |
| Cài cùng Go 1.27.4, chạy `go version` | Cả hai | [ ] |
| Đổi `project_02_src` thành `project_02_source` (một commit riêng) | A | [ ] |
| Test `/register` bằng `curl` (4 trường hợp), tạo `api/models.go`, push `feature/server-auth` | A | [ ] |
| Học Go cơ bản (A Tour of Go), chạy thử AES-GCM mẫu | B (A nếu còn thời gian) | [ ] |
| Gán task trên Jira theo nhãn `owner-A` / `owner-B` | Cả hai | [ ] |

## 3. P1: Xác thực và crypto (07-09/12)

| Ngày | A (server) | B (client, crypto) |
|---|---|---|
| 07/12 | `POST /login`, JWT, trả `kdf_salt` | `crypto/aesgcm.go` + test round-trip |
| 08/12 | `middleware.go`, `auth_test.go` | `client/api.go`, `client/session.go` |
| 09/12 | Mở pull request, sửa theo review | CLI `register` và `login`, **ghép nối thử với server của A** |

**Mốc M1 (09/12)**
- [ ] B gọi `register` rồi `login` từ client vào server thật, token lưu được.
- [ ] AES-GCM có test pass: sai khóa hoặc sai tag thì giải mã lỗi.
- [ ] Mã lỗi khớp `API.md` (`409` trùng username, `401` sai thông tin).

## 4. P2: Ghi chú và chia sẻ link (10-14/12)

Giai đoạn nặng nhất. Phần server của A nặng hơn, nên B hỗ trợ theo mục 8.

| Ngày | A (server) | B (client, crypto) |
|---|---|---|
| 10/12 | `POST /notes`, `GET /notes`, `GET /notes/{id}`, `DELETE /notes/{id}` | `crypto/keywrap.go` (bọc khóa từ mật khẩu) |
| 11/12 | Hoàn thiện notes, giới hạn 10 MB | CLI `upload`, `list`, `delete` |
| 12/12 | `POST /notes/{id}/shares`, `GET /s/{share_id}` (kiểm hết hạn, trong transaction) | CLI `download` (giải mã ghi chú cá nhân) |
| 13/12 | `DELETE /shares/{share_id}`, `pubkey.go` (làm sớm để B có API cho E2EE) | `crypto/shareurl.go`, CLI `share`, `unshare`, `open` |
| 14/12 | **Cả hai chạy end-to-end** và sửa lỗi ghép nối | |

**Mốc M2 (14/12)** (mốc quan trọng nhất; đạt M2 là đã có sản phẩm nộp được)
- [ ] Upload ghi chú đã mã hóa, tải về giải mã đúng.
- [ ] Tạo link chia sẻ, mở link giải mã được (khóa nằm sau `#`, không gửi lên server).
- [ ] Link hết hạn thì bị từ chối (`410`).
- [ ] Thu hồi link thì bị từ chối (`410`).
- [ ] Server chỉ lưu ciphertext, không lưu khóa AES dạng rõ.

**Điểm quyết định (14/12):** nếu M2 chưa chạy, dừng thêm tính năng mới, dồn sức sửa M2 và chỉ làm E2EE ở mức tối thiểu.

## 5. P3: E2EE, dọn dẹp, test (15-18/12)

| Ngày | A (server) | B (client, crypto) |
|---|---|---|
| 15/12 | Chia sẻ E2EE phía server (recipient, `403` với người khác), `GET /shared-with-me` | `crypto/ecdh.go`: X25519 + HKDF, hủy khóa phiên |
| 16/12 | `share_expiry_test.go`, `auth_test.go` hoàn chỉnh | CLI chia sẻ E2EE, `e2ee_test.go` |
| 17/12 | `cleanup.go` (dọn dữ liệu hết hạn), `max_access` nếu chưa làm | `crypto_test.go` hoàn chỉnh, kiểm tra khóa không lộ lên server |
| 18/12 | **Feature freeze.** Chạy `go test ./...`, sửa lỗi | Sửa lỗi, kiểm tra từ máy sạch |

**Mốc M3 (18/12)**
- [ ] Đủ chức năng bắt buộc, E2EE cơ bản chạy được.
- [ ] `go test ./...` pass.
- [ ] Từ sau ngày này **chỉ sửa lỗi**, không thêm tính năng.

## 6. P4: Báo cáo và nộp (19-22/12)

| Ngày | Việc | Ai | Xong |
|---|---|---|---|
| 19/12 | Hoàn thiện sơ đồ kiến trúc và sơ đồ luồng; viết nốt các phần báo cáo còn dở; liệt kê tên và phiên bản thư viện | Cả hai | [ ] |
| 20/12 | README (cách chạy); kiểm tra build từ máy sạch (clone repo mới, `go build ./...`, chạy theo README); ghép báo cáo, xuất PDF | Cả hai | [ ] |
| 21/12 | Đóng gói `<MSSV1-MSSV2>.zip` đúng cấu trúc đề; mở zip kiểm tra lại; **nộp sớm** | A | [ ] |
| 22/12 | Ngày dự phòng, chỉ dùng khi có sự cố | | [ ] |

Cấu trúc nộp bài:

```
<MSSV1-MSSV2>.zip
├── project_02_source/
├── project_02_report/   (PDF)
└── project_02_test/
```

MSSV sắp xếp theo thứ tự trong danh sách lớp. Không đưa file `.db`, `.env`, khóa vào zip. Báo cáo không chứa mã nguồn.

## 7. Báo cáo viết song song

| Từ ngày | Việc |
|---|---|
| 09/12 trở đi | Mỗi lần gặp vấn đề lạ thì ghi vào "Thách thức và giải pháp" |
| 14/12 (sau M2) | Vẽ sơ đồ luồng: đăng nhập, upload, truy cập link |
| 15-18/12 | Viết phần thiết kế và chi tiết cài đặt của phần mình |
| Mỗi khi thêm thư viện | Ghi tên và phiên bản vào danh sách chung |

Các mục báo cáo theo đề: tổng quan ứng dụng, thiết kế và kiến trúc (kèm tên và phiên bản thư viện/công cụ, sơ đồ), chi tiết cài đặt, thách thức và giải pháp, kiểm thử, cải tiến tương lai.

## 8. Cân bằng tải

- B nhận thêm **vẽ sơ đồ** và **viết `README`** để A tập trung code server.
- Nếu B xong phần của mình sớm, B viết `share_expiry_test.go` hoặc hỗ trợ `middleware` cho A.
- Các task tùy chọn: `cleanup.go`, `GET /notes/{id}/shares`, rate limit `/login`. Làm nếu còn thời gian, nếu không thì ghi vào "cải tiến tương lai".

## 9. Nếu trễ: cắt theo thứ tự

1. Rate limit `/login`, `GET /notes/{id}/shares`.
2. `cleanup.go` (tự động xóa dữ liệu hết hạn).
3. `max_access` và yêu cầu đăng nhập khi mở link.
4. **Không cắt:** xác thực, AES-GCM, link hết hạn và thu hồi, E2EE cơ bản (đề có yêu cầu kiểm thử riêng), test, báo cáo.

## 10. Quy tắc làm việc

- Mỗi người một nhánh feature, merge vào `main` bằng pull request, người kia review.
- `main` luôn build được.
- Họp ngắn 2-3 lần mỗi tuần; bị kẹt hơn nửa ngày thì báo ngay.
- Mọi thay đổi API sửa `API.md` và báo người kia trước.
- Không commit file `.db`, `.env`, khóa bí mật, token.
- Sau mỗi mốc M1, M2, M3: cập nhật Jira (kéo task sang Done) và ghi nhanh vào báo cáo.

## 11. Theo dõi tiến độ

| Mốc | Hạn | Trạng thái | Ghi chú |
|---|---|---|---|
| P0 xong | 06/12 | | |
| M1 | 09/12 | | |
| M2 | 14/12 | | |
| M3 (feature freeze) | 18/12 | | |
| Báo cáo xong | 20/12 | | |
| Nộp bài | 21/12 | | |
