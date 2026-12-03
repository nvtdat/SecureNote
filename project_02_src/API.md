# SecureNote API

Hợp đồng API giữa **client** và **server**. Mọi thay đổi phải báo người kia trước và sửa file này qua pull request.

## 1. Quy ước chung

- Giao thức HTTP, dữ liệu JSON (`Content-Type: application/json`).
- Dữ liệu nhị phân (ciphertext, nonce, khóa đã bọc, public key, salt) gửi dạng **base64** (chuẩn, có padding) trong JSON.
- Xác thực: header `Authorization: Bearer <JWT>` cho API ghi "Đăng nhập: Có".
- Thời gian: RFC 3339, UTC, ví dụ `2026-12-10T08:00:00Z`.
- ID (`note_id`, `share_id`): chuỗi ngẫu nhiên không đoán được (UUIDv4 hoặc 16-32 byte base64url). **Không dùng số tự tăng.**
- Giới hạn kích thước ghi chú: 10 MB (vượt thì trả `413`).
- Lỗi trả về thống nhất:

```json
{ "error": "mô tả ngắn" }
```

## 2. Bảng mã lỗi

| Mã | Ý nghĩa |
|---|---|
| 400 | Dữ liệu sai định dạng hoặc thiếu trường |
| 401 | Chưa đăng nhập, token sai/hết hạn, hoặc sai thông tin đăng nhập |
| 403 | Không có quyền (ví dụ không phải người nhận được chỉ định) |
| 404 | Không tìm thấy (cũng dùng cho "không phải của bạn") |
| 409 | Trùng (username đã tồn tại) |
| 410 | Share đã hết hạn, đã thu hồi hoặc hết lượt truy cập |
| 413 | Dữ liệu quá lớn |
| 500 | Lỗi server |

## 3. Bảng tổng hợp

| # | Method | Endpoint | Đăng nhập | Giai đoạn | Chức năng |
|---|---|---|---|---|---|
| 1 | GET | `/ping` | Không | 1 | Kiểm tra server sống |
| 2 | POST | `/register` | Không | 1 | Đăng ký |
| 3 | POST | `/login` | Không | 1 | Đăng nhập, nhận JWT |
| 4 | POST | `/notes` | Có | 1 | Upload ghi chú đã mã hóa |
| 5 | GET | `/notes` | Có | 1 | Liệt kê ghi chú của mình |
| 6 | GET | `/notes/{id}` | Có | 1 | Tải ghi chú (chủ sở hữu) |
| 7 | DELETE | `/notes/{id}` | Có | 1 | Xóa ghi chú |
| 8 | POST | `/notes/{id}/shares` | Có | 1 | Tạo chia sẻ |
| 9 | GET | `/s/{share_id}` | Tùy share | 1 | Truy cập link chia sẻ |
| 10 | DELETE | `/shares/{share_id}` | Có | 1 | Thu hồi chia sẻ |
| 11 | GET | `/notes/{id}/shares` | Có | 2 | Liệt kê các share của một ghi chú |
| 12 | PUT | `/me/pubkey` | Có | 2 | Đăng ký public key X25519 |
| 13 | GET | `/users/{username}/pubkey` | Có | 2 | Lấy public key người nhận |
| 14 | GET | `/shared-with-me` | Có | 2 | Ghi chú được chia sẻ riêng cho mình (E2EE) |

Giai đoạn 1 là bắt buộc, làm trước. Giai đoạn 2 làm sau khi giai đoạn 1 chạy end-to-end.

## 4. Chi tiết

### 1. `GET /ping`

Response `200`:

```json
{ "status": "ok" }
```

### 2. `POST /register`

Request:

```json
{ "username": "dat", "password": "matkhau-du-dai" }
```

Response `201`:

```json
{ "message": "registered" }
```

Lỗi: `400` thiếu dữ liệu hoặc mật khẩu quá yếu/ngắn; `409` username đã tồn tại.

Server tự sinh `kdf_salt` ngẫu nhiên (16 byte) cho user này khi đăng ký.

### 3. `POST /login`

Request: giống `/register`.

Response `200`:

```json
{
  "token": "<jwt>",
  "expires_at": "2026-12-03T10:00:00Z",
  "kdf_salt": "<base64, 16 byte>"
}
```

- `kdf_salt`: salt để **client** dẫn xuất khóa bọc (wrap key) từ mật khẩu. Salt này **khác** salt Argon2id mà server dùng để băm mật khẩu, và client phải dùng tham số KDF khác để khóa bọc không thể suy ra từ giá trị server lưu.
- Lỗi: `401` với thông báo chung `"invalid credentials"`, không phân biệt sai username hay sai mật khẩu.

### 4. `POST /notes`

Request:

```json
{
  "filename": "ghichu.txt",
  "ciphertext": "<base64>",
  "nonce": "<base64, 12 byte>",
  "wrapped_key": "<base64>",
  "wrap_nonce": "<base64, 12 byte>"
}
```

- `ciphertext` đã bao gồm tag xác thực GCM (16 byte cuối).
- `wrapped_key`: khóa AES của ghi chú, đã mã hóa bằng khóa dẫn xuất từ mật khẩu.

Response `201`:

```json
{ "note_id": "..." }
```

Lỗi: `400`, `401`, `413`.

### 5. `GET /notes`

Response `200`:

```json
{
  "notes": [
    {
      "note_id": "...",
      "filename": "ghichu.txt",
      "size": 1234,
      "created_at": "2026-12-03T08:00:00Z",
      "share_count": 1
    }
  ]
}
```

### 6. `GET /notes/{id}`

Response `200`:

```json
{
  "note_id": "...",
  "filename": "ghichu.txt",
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "wrapped_key": "<base64>",
  "wrap_nonce": "<base64>"
}
```

Lỗi: `404` nếu không tồn tại hoặc không phải của mình.

### 7. `DELETE /notes/{id}`

Response `204`. Xóa luôn các share liên quan.

Lỗi: `404`.

### 8. `POST /notes/{id}/shares`

Request:

```json
{
  "expires_at": "2026-12-10T08:00:00Z",
  "max_access": 3,
  "require_auth": false,
  "recipient": "an",
  "recipient_wrapped_key": "<base64>",
  "ephemeral_public_key": "<base64>"
}
```

| Trường | Bắt buộc | Ghi chú |
|---|---|---|
| `expires_at` | Có | Phải ở tương lai, tối đa 30 ngày kể từ lúc tạo |
| `max_access` | Không | Bỏ trống = không giới hạn lượt |
| `require_auth` | Không | Mặc định `false` |
| `recipient`, `recipient_wrapped_key`, `ephemeral_public_key` | Không | Chỉ dùng cho chia sẻ E2EE tới một người cụ thể (giai đoạn 2) |

Response `201`:

```json
{ "share_id": "...", "expires_at": "2026-12-10T08:00:00Z" }
```

Link công khai do **client** tự ghép: `http://host:port/s/<share_id>#<khóa_base64url>`.
Phần sau `#` không bao giờ gửi lên server.

Lỗi: `400` (`expires_at` sai/quá xa), `401`, `404` (ghi chú không phải của mình).

### 9. `GET /s/{share_id}`

Response `200`:

```json
{
  "filename": "ghichu.txt",
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "ephemeral_public_key": "<base64, chỉ có nếu là share E2EE>",
  "recipient_wrapped_key": "<base64, chỉ có nếu là share E2EE>"
}
```

Server kiểm tra theo thứ tự:

1. Không tìm thấy share: `404`
2. Đã thu hồi: `410`
3. Quá `expires_at`: `410`
4. `access_count >= max_access`: `410`
5. Share yêu cầu đăng nhập mà không có token hợp lệ: `401`
6. Share có `recipient` mà người truy cập không phải người đó: `403`
7. Tăng `access_count` **trong cùng transaction** rồi trả dữ liệu.

### 10. `DELETE /shares/{share_id}`

Response `204`. Các lần truy cập sau trả `410`.

Lỗi: `404` nếu không phải share của mình.

### 11. `GET /notes/{id}/shares` (giai đoạn 2)

Response `200`:

```json
{
  "shares": [
    {
      "share_id": "...",
      "expires_at": "2026-12-10T08:00:00Z",
      "max_access": 3,
      "access_count": 1,
      "revoked": false,
      "recipient": null
    }
  ]
}
```

### 12. `PUT /me/pubkey` (giai đoạn 2)

Request:

```json
{ "public_key": "<base64, X25519 32 byte>" }
```

Response `200`:

```json
{ "message": "ok" }
```

### 13. `GET /users/{username}/pubkey` (giai đoạn 2)

Response `200`:

```json
{ "username": "an", "public_key": "<base64>" }
```

Lỗi: `404` nếu người dùng không tồn tại hoặc chưa đăng ký public key.

### 14. `GET /shared-with-me` (giai đoạn 2)

Response `200`:

```json
{
  "shares": [
    {
      "share_id": "...",
      "filename": "ghichu.txt",
      "from": "dat",
      "expires_at": "2026-12-10T08:00:00Z"
    }
  ]
}
```

Chỉ trả các share còn hiệu lực mà mình là `recipient`.

## 5. Nguyên tắc bắt buộc

1. Server **không bao giờ** nhận hay lưu khóa AES dạng rõ. Chỉ nhận `wrapped_key` hoặc không nhận khóa nào (link công khai).
2. Server tự kiểm `expires_at` và `max_access`, không tin client.
3. Mật khẩu chỉ lưu dạng hash Argon2id kèm salt.
4. Dùng `404` cho cả "không tồn tại" và "không phải của bạn".
5. Nonce GCM luôn sinh ngẫu nhiên mới cho mỗi lần mã hóa (phía client).
6. Chạy HTTP trên localhost cho đồ án; thực tế phải dùng HTTPS (ghi vào báo cáo).

## 6. Cách làm song song

- Server test từng endpoint bằng `curl` hoặc Postman.
- Client có thể viết mock server nhỏ trả JSON mẫu theo đúng định dạng trên để không phải chờ server.