package dev.nelszack.passwordmanager

import org.junit.Assert.*
import org.junit.Test

class VerificationFieldsTest {
    @Test
    fun recognizesExplicitCodeHintsWithoutGuessingFromANumericInput() {
        for (hint in
            listOf(
                "one-time-code",
                "totpPin",
                "verificationCode",
                "smsOTP",
                "otp",
                "authenticator code",
                "mfa",
                "2fa",
                "security code",
                "verification PIN",
                "smsOTPCode",
            )) {
            assertTrue(hint, VerificationFields.isCode(hint, AutofillRulesFixture.login))
        }
        for (hint in
            listOf(
                "password",
                "username",
                "email",
                "coupon code",
                "zip code",
                "pin",
                "cvv",
                "account number",
                "one-time-code CVV",
                "mfa cc-csc",
                "card verification code",
                "adoption",
            )) {
            assertFalse(hint, VerificationFields.isCode(hint, AutofillRulesFixture.login))
        }
    }
}
