import unittest
from log_masker import mask


class TestMask(unittest.TestCase):
    def test_phone(self):
        out, st = mask("用户13812345678登录成功")
        self.assertEqual(out, "用户138****5678登录成功")
        self.assertEqual(st["phone"], 1)

    def test_id_card(self):
        out, _ = mask("身份证430123199901011234")
        self.assertEqual(out, "身份证430123********1234")

    def test_bank_card(self):
        out, _ = mask("卡号6222021234567890123支付")
        self.assertTrue(out.startswith("卡号6222"))
        self.assertTrue(out.endswith("0123支付"))
        self.assertNotIn("123456789", out)

    def test_email(self):
        out, _ = mask("邮箱 test123@qq.com 已验证")
        self.assertEqual(out, "邮箱 te***@qq.com 已验证")

    def test_jwt_and_bearer(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
        out, st = mask(f"Authorization: Bearer {jwt}")
        self.assertNotIn("eyJ", out)
        self.assertGreaterEqual(sum(st.values()), 1)

    def test_secret_kv(self):
        out, _ = mask('{"password": "hunter2secret", "user": "li"}')
        self.assertNotIn("hunter2secret", out)
        self.assertIn('"user": "li"', out)

    def test_normal_log_untouched(self):
        src = "2026-12-31 15:37 INFO 订单 ORD20261231001 创建成功，金额 99.00"
        out, st = mask(src)
        self.assertEqual(out, src)
        self.assertEqual(st, {})

    def test_mixed_line(self):
        out, st = mask("phone=13900001111 email=a1b2@163.com token=abcdef123456")
        self.assertNotIn("13900001111", out)
        self.assertNotIn("a1b2@163.com", out)
        self.assertNotIn("abcdef123456", out)
        self.assertGreaterEqual(sum(st.values()), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
