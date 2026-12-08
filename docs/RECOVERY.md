# ViPath LV4S-R v0.3.1 — Phục hồi ngôn ngữ từ dư thừa có cấu trúc
Tác giả định hướng: Long Ngo. ViPath là bộ suy luận chuỗi tiếng Việt kết hợp CVNSS4.0, balanced trit, lattice DAG, KiFa Viterbi, Forward–Backward và Top-K. Lấy cảm hứng từ mã Reed–Solomon của QR: không dựa duy nhất vào ký hiệu lỗi, khai thác thông tin còn nguyên và thông tin dự phòng để phục hồi.

## Hai chế độ, hai mức bảo đảm
- Suy luận thống kê: X là phiên bản nhiễu của W. W* = argmin [E_channel(X|W)+E_lex(W)+E_bigram(W)+E_context(W)+E_seg(W)]. Dư thừa tự nhiên từ âm tiết, từ vựng, quan hệ trước/sau, ngữ cảnh, phân đoạn. Đây không phải parity đại số; không bảo đảm chính xác ý định.
- Sidecar RS tùy chọn: tạo từ câu NFC gốc trước khi bị lỗi; UTF-8, GF(256) đa thức 0x11d, generator roots alpha^0..alpha^(r-1), alpha=2, block <=255-r byte, mặc định r=16. Lưu byte length và parity từng block. Kiểm tra câu Top-K bằng mã hóa lại. Đây là lọc danh sách bằng parity thật, không phải bộ giải mã đại số RS hay định dạng QR. Match duy nhất trong danh sách không chứng minh duy nhất toàn không gian, parity có thể va chạm, không xác thực. NFC không bảo toàn Unicode phân rã byte-for-byte.

## LV4S-R: giữ nguyên bốn tầng
1. Lattice: converter bất biến + lexicon + edit-1; trit ký hiệu và mask -1/0/+1; OOV bảo toàn.
2. Constraint: chi phí kênh nhiễu, bigram hai chiều, co-occurrence và BFS liên thông; recover() không cắt cứng.
3. Forward–Backward: log-sum-exp và posterior trên lattice cơ sở; 2 worker tùy chọn.
4. Viterbi/Top-K: tối ưu cơ sở, phân đoạn/context rerank trong K; lớp R mở rộng K tối đa 64, xét biên điểm, entropy (diagnostic), khối lượng Top-K và posterior vị trí thay đổi. Giữ input nếu thiếu bằng chứng. Không tự động áp dụng. Match parity duy nhất trả text ứng viên, autoApply vẫn false; nhiều match hoặc không match trả input.

## API
```js
import {train} from './lv4s.mjs';
import {corpus,phrases} from './corpus.mjs';
import {recover,sidecar} from './recovery.mjs';
const m=train(corpus,[],phrases);
const info=sidecar('mẹ mua cá ở chợ',16);
console.log(await recover('me mua ca o cho',m,{mode:'plain',sideInfo:info}));
console.log(await recover('me mua ca o cho',m,{mode:'plain'}));
```
Ngưỡng margin=1, posterior=.8, mass=.9 là heuristic chưa hiệu chuẩn. Top-K mass thuộc phân bố base lattice, không phải xác suất neural. K lớn không khắc phục thiếu ứng viên. Sidecar phải đến từ nguồn tin cậy, không suy ra từ câu lỗi. RS chuẩn [n,k] có giới hạn 2e+s<=n-k trên symbol một block khi có decoder đại số; không áp dụng cho list filtering ViPath. Entropy chỉ chẩn đoán, chưa trực tiếp điều khiển K. Không có decoder erasure tùy ý, native GF(27) hay huấn luyện corpus lớn.

## Nguồn tham khảo
- DENSO WAVE: https://www.qrcode.com/en/about/error_correction.html
- Carnegie Mellon: https://www.cs.cmu.edu/~realworld/reedsolomon/reed_solomon_codes.html
- IEEE: https://technav.ieee.org/topic/reed-solomon-codes/
## Hướng nghiên cứu
Explicit erasure candidates, weighted edit transducer, calibrated confidence, Vcorplus held-out benchmark, GF(27) nghiên cứu (khác GF(256) và Z/27Z), algebraic decoder cho gói mã hóa nếu cần.
