# Bộ nhớ cục bộ AI-SOC Pro 1.0.1

Từ thư mục gốc chạy `START_SOC_101.cmd --tenant orgA --environment prod`.
Hai ID phân biệt chữ hoa và chữ thường, do người vận hành khai báo, không đổi kết nối SIEM. Mở phiên riêng cho từng phạm vi. SQLite không cung cấp phân quyền giữa những người có quyền đọc file. Bảo vệ bằng quyền hệ thống tệp. Không nhập bí mật làm định danh.

## Lệnh tại INC

- `knowledge linux auditd syscall`, `knowledge windows sysmon`, `knowledge object.fullpath` tìm theo từ khóa. `knowledge 123` dùng trường, OS, nguồn, action và loại INC trong cache. `gaps 123` báo dữ liệu thiếu và trạng thái handbook.
- `similar 123` chỉ đọc tối đa năm bản ghi cùng hành vi trong cùng tenant và environment, ưu tiên cùng rule và host. Loại chính INC đó. Đối chiếu dấu hiệu hiện tại với từng bản ghi. Trường hiện diện không chứng minh giá trị trùng nhau. Kiểm tra timeline, chủ thể, session, kết quả và chứng cứ gốc trước khi nhận định.
- `feedback TP 123`, `fp 123`, `bp 123` ghi nhãn. `learn linux 123` ghi liên kết đến playbook đã duyệt cho case. Chủ đề gồm linux, windows, authentication, network, file, unknown. Không tự tạo hay chỉnh sửa nội dung playbook. Nhập ID analyst, mã EV-123, T-123, CASE-123 hoặc TICKET-123 và YES sau khi kiểm chứng. ID tự khai, không xác thực danh tính. Mỗi loại xác nhận mới thay thế bản cùng phạm vi, INC, rule, host và hành vi. Thời gian UTC.
- Bỏ INC để chọn kết quả gần nhất trong 20 lượt. Cần trace hoàn chỉnh, một host, ID rule và host dạng ngắn, có hành vi nhận diện được để ghi. MOCK không truy cập bộ nhớ thật. Không chạy lại trace chỉ để học.
- `python -B inc_console.py evaluate` chạy offline. Sáu biến thể tệp ADS và phiên đăng nhập đo khả năng giữ verdict cần xác minh, không đo phân loại TP/FP/BP. Queries đếm lượt gọi client giả, ms là thời gian máy cục bộ, model_tokens bằng 0 vì không gọi mô hình.

## Handbook

Trong knowledge/ của v101 hoặc ai-soc, đặt PDF và thư mục handbook/ bên cạnh nhau. Mỗi Markdown trong handbook/ dành cho một mục đã kiểm chứng. Bốn dòng đầu lần lượt là tên PDF (không đường dẫn), mã chương, số trang PDF tính từ 1 và từ khóa cách nhau bằng khoảng trắng. Sau một dòng trống là tiêu đề và tóm tắt. Chỉ mục dựng lại khi tra cứu. Bộ đọc kiểm tra định dạng và sự hiện diện của file, không tự đọc PDF hoặc xác thực nội dung, số trang hay phiên bản nguồn. Sáu Markdown ở cấp trên là hướng dẫn nội bộ độc lập.

## Database

knowledge/cases-v1.sqlite3 được tạo sau YES đầu tiên. Không nhập ai-soc/knowledge/feedback.sqlite3 vì thiếu phạm vi và analyst. CLI ghi cũ của v101 đã ngừng dùng. Không sửa bản ai-soc cũ.
Trước mọi migration tương lai, dừng ghi, dùng SQLite backup sang file mới có quyền hạn chế, kiểm tra integrity_check, user_version và số dòng từng bảng, thử khôi phục và migration trên bản sao. Nếu chưa kiểm chứng thì giữ nguyên bản gốc. Không tự gán tenant cho dữ liệu cũ. Chạy `python -B -X utf8 -m unittest discover` từ ai-soc-v101.
