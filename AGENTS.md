# Quy tắc dự án
- Ưu tiên hàm, thư viện và lệnh có sẵn: POSIX, cJSON, SQLite, OpenSSL, Python standard library. Chỉ tự viết phần kết nối và nghiệp vụ cần thiết.
- Ưu tiên hoàn thành chức năng môn học; chưa làm bảo mật nâng cao hoặc abstraction không cần thiết. Xử lý lỗi I/O và giới hạn buffer để chức năng chạy đúng.
- Comment tiếng Việt ở đầu mỗi hàm: chức năng, đầu vào, đầu ra/mã lỗi; ghi ownership khi liên quan. Trong hàm comment từng bước lớn; giải thích kỹ phần khó, không diễn giải lại từng câu lệnh đơn giản.
- Mục tiêu build/runtime: Linux/WSL. Không đánh dấu nghiệm thu Linux bằng kết quả macOS.

## Mức chi tiết comment
- Header hàm phải nêu ý nghĩa tham số, điều kiện gọi, tất cả nhánh trả về và ownership/tác dụng phụ có liên quan. Không chỉ lặp lại tên hàm.
- Với parser/queue/event loop, giải thích vì sao phải giữ phần dư, dùng memmove, cập nhật offset, chờ EAGAIN và dừng đọc khi queue thiếu chỗ. Comment phải giúp người mới lần theo luồng; không gọi hàm chưa implement là tính năng đã chạy.

## Review và phát triển từ ngày 3
- Thứ tự ưu tiên: đúng yêu cầu đã đăng ký, bám slide môn học, code dễ giải thích, dùng API/thư viện sẵn có; không mở rộng thành server production.
- Giữ TCP socket POSIX, select(), fcntl(O_NONBLOCK), TLP, buffer partial send/recv, backpressure, session theo kết nối, SQLite/cJSON/OpenSSL. Không chuyển thành blocking server để giảm code.
- Giữ contract giữa Hưng và Hoàng. Nếu đổi API, protocol hoặc schema, cập nhật docs/protocol.md và nêu ảnh hưởng.
- Mỗi hàm C có comment Doxygen tiếng Việt: @brief, mô tả luồng khi cần, @param[in]/[out]/[in,out] cho từng tham số, @return cho mọi nhánh; nêu ownership và cleanup.
- Trong hàm phức tạp, comment theo bước lớn. Ở lời gọi thư viện quan trọng, giải thích tác dụng, tham số/flag và cách xử lý kết quả: socket/select/fcntl, byte order, memcpy/memmove, SQLite, OpenSSL, cJSON, file POSIX. Không comment máy móc câu lệnh hiển nhiên.
- Format C thống nhất: một câu lệnh mỗi dòng, dấu ngoặc nhọn rõ ràng, tên biến có ý nghĩa, tránh toán tử điều kiện lồng nhau và for(;;). Chỉ tạo helper khi có nghiệp vụ hoặc tái sử dụng rõ.
- Sau thay đổi chạy test ngày 1–3 và regression cho lỗi sửa. Ưu tiên clean build và test trên Linux/WSL, kiểm warning; kết quả macOS không thay thế nghiệm thu Linux. Không xóa/làm yếu test để pass.
