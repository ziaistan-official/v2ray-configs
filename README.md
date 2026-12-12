# Ziaistan V2Ray Subscriptions

| Feed | Where to get it |
| --- | --- |
| By country | [Country remarks and raw URLs](COUNTRY_SUBSCRIPTIONS.md) |
| All countries | [all_configs.txt](https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main/all_configs.txt) |
| By protocol | [VLESS](https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main/Protocols/vless.txt) · [VMess](https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main/Protocols/vmess.txt) · [Shadowsocks](https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main/Protocols/ss.txt) · [Trojan](https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main/Protocols/trojan.txt) |
| Mixed subscriptions | [Subscription sets](Subscriptions/). Open a file and copy its **Raw** URL. |

## Add a subscription in V2RayNG

1. Open **Subscription group settings** and tap **+**.
2. Enter the country’s **Remark** and paste its raw **Subscription URL**. For any other feed, choose your own remark.
3. Save, then select **Update subscription**. Use either the country feeds or the combined feed to avoid duplicates.

Every published proxy is named `Ziaistan <flag> <country>`. New country feeds are generated as upstream adds recognized countries or territories. Protocol and mixed feeds match against upstream's country data and omit entries without a clear match instead of guessing. A feed with no matches stays empty at the same URL.

Country feeds are sorted independently by TCP connect time from the GitHub runner. The combined feed keeps that order within each country. These timings do not measure speed or availability on your device.

## Refreshes

[GitHub Actions](https://github.com/ziaistan-official/v2ray-configs/actions/workflows/refresh-subscriptions.yml) checks for changes in [SoliSpirit/v2ray-configs](https://github.com/SoliSpirit/v2ray-configs) on a 15-minute schedule and validates every remark before publishing. GitHub may delay or skip scheduled runs. Maintainers can use **Run workflow** for an immediate refresh.
