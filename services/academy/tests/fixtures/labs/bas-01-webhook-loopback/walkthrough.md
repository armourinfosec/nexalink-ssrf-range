# Walkthrough

1. Sign in at http://127.0.0.1:9080/login as `maya.chen`.
2. Open **Webhooks** and press **Send test** with this URL:

```http
POST /integrations/webhooks/wh_1/test HTTP/1.1
Host: 127.0.0.1:9080

url=http://127.0.0.1:8001/
```

| Step | What you see |
|---|---|
| 1 | The console's index |

<script>alert(1)</script>
<p style="color:red" onclick="x()">Styled text</p>
