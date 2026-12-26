# Linux / auditd

linux auditd syscall auid execve pid ppid

Ghép SYSCALL, EXECVE và PATH theo host và mã sự kiện audit. So auid với uid hiệu lực, kiểm tra session, PID cha và thời điểm khởi chạy để loại PID tái sử dụng. Kiểm tra kết quả syscall trước khi nói thao tác thành công.

Nguồn: hướng dẫn nội bộ soạn mới, chưa đối chiếu handbook.
