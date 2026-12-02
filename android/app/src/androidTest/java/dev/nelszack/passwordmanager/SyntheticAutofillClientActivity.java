package dev.nelszack.passwordmanager;

/** Framework-only Java: the test APK also runs outside instrumentation's target classloader. */
public class SyntheticAutofillClientActivity extends android.app.Activity {
    private android.widget.EditText user;
    private android.widget.EditText password;
    /** Sign-up mode only: the new password's confirmation field. */
    private android.widget.EditText confirmation;
    private final android.content.BroadcastReceiver control = new android.content.BroadcastReceiver() {
        @Override public void onReceive(android.content.Context context, android.content.Intent intent) {
            if ("dev.nelszack.passwordmanager.TEST_CHECK_CLIENT".equals(intent.getAction())) {
                // Return only assertion bits, never field values.
                if (confirmation != null) {
                    String chosen = password.getText().toString();
                    setResultCode((chosen.length() >= 12 ? 1 : 0)
                        | (!chosen.isEmpty() && chosen.equals(confirmation.getText().toString()) ? 2 : 0));
                } else {
                    setResultCode((user != null && "synthetic-inline-user".equals(user.getText().toString()) ? 1 : 0)
                        | (password != null && "synthetic-password".equals(password.getText().toString()) ? 2 : 0));
                }
            } else finish();
        }
    };
    @Override protected void onDestroy() { unregisterReceiver(control); super.onDestroy(); }
    private android.widget.EditText passwordField(String hint, String autofillHint) {
        android.widget.EditText field = new android.widget.EditText(this);
        field.setHint(hint);
        field.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setAutofillHints(autofillHint);
        field.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_YES);
        return field;
    }
    // Android 28–32 have no exported receiver flag requirement. Test-only controls.
    @android.annotation.SuppressLint("UnspecifiedRegisterReceiverFlag")
    @Override protected void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        boolean signup = getIntent().getBooleanExtra("signup", false);
        android.content.IntentFilter filter = new android.content.IntentFilter("dev.nelszack.passwordmanager.TEST_FINISH_CLIENT");
        filter.addAction("dev.nelszack.passwordmanager.TEST_CHECK_CLIENT");
        if (android.os.Build.VERSION.SDK_INT >= 33) registerReceiver(control, filter, RECEIVER_EXPORTED);
        else registerReceiver(control, filter);
        android.widget.LinearLayout container = new android.widget.LinearLayout(this);
        container.setOrientation(android.widget.LinearLayout.VERTICAL);
        container.setPadding(32, 64, 32, 32);
        android.widget.TextView title = new android.widget.TextView(this);
        title.setText(signup ? "Synthetic sign-up test" : "Synthetic autofill test");
        container.addView(title);
        user = new android.widget.EditText(this);
        user.setHint("Synthetic username");
        user.setInputType(android.text.InputType.TYPE_CLASS_TEXT);
        user.setAutofillHints(android.view.View.AUTOFILL_HINT_USERNAME);
        user.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_YES);
        container.addView(user);
        // Sign-up forms mark both fields as new passwords (androidx HintConstants "newPassword").
        password = signup
            ? passwordField("Synthetic new password", "newPassword")
            : passwordField("Synthetic password", android.view.View.AUTOFILL_HINT_PASSWORD);
        container.addView(password);
        if (signup) {
            confirmation = passwordField("Confirm synthetic new password", "newPassword");
            container.addView(confirmation);
        }
        // Suggestions show on the focused field, so a sign-up asks from the new password.
        android.widget.EditText focus = signup ? password : user;
        android.widget.Button request = new android.widget.Button(this);
        request.setText("Request test suggestions");
        request.setOnClickListener(view -> {
            focus.requestFocus();
            getSystemService(android.view.inputmethod.InputMethodManager.class).showSoftInput(focus, 0);
            getSystemService(android.view.autofill.AutofillManager.class).requestAutofill(focus);
        });
        container.addView(request);
        setContentView(container);
    }
}
