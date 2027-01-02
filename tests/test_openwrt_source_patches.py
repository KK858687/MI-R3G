#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline, real git-apply and vendor-source tests; never run init/CGI/builds.

The compressed fixtures are COMPLETE original files from official OpenWrt
v25.12.7 commit 9b2171e9c4934faed2e074f9075c26686b55b505, not mock recipes.
They were checked byte-for-byte against the clean upstream Git objects before
capture. Compression keeps the full dnsmasq init fixture bounded in this single
test file. SHA256 checks below are independent of the production constants.
Only isolated temporary copies are patched. No network access is required.
"""

import base64
import contextlib
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import zlib


PROJECT = Path(__file__).resolve().parents[1]
FORTIFY = "toolchain/fortify-headers/Makefile"
DNSMASQ = "package/network/services/dnsmasq/files/dnsmasq.init"
BROADCOM = "package/kernel/mac80211/broadcom.mk"
SELECTED_PATCH = "patches/openwrt/911-r3g-selected-downloads.patch"
ARCHIVE = "fortify-headers-1.1.tar.zst"
SOURCE_SHA = "f2ce18b031aecbf43d18142941ece7c90691a8b4e96fbb1d5af94f24e5572dad"
BASE_COMMIT = "9b2171e9c4934faed2e074f9075c26686b55b505"
PACKAGES_COMMIT = "96f770111db45309b676bfb672a780ec95ef7091"
PATCH = "patches/openwrt/910-r3g-dnsmasq-fortify.patch"
EXPECTED = {
    BROADCOM: {
        "before_sha256": "62ce9c0c9634ea73d43e27504f0dc4eda177486f81781f191740183328f78ede",
        "after_sha256": "aea9080876c6e387ca73fa2a9bf354211a9fb38c6b58498764d191ffc5929e9b",
    },
    FORTIFY: {
        "before_sha256": "f4570532953b687d21d53fd0a68cc542e9b0e578b47f30350c19f2f3aa0894cc",
        "after_sha256": "7193582dca18049c91eb889e7e1fe6315d71576af767822d2739c6c88cd703e1",
    },
    DNSMASQ: {
        "before_sha256": "610f043921f86083ef8e28f34acc2f853145469c6ae4f2994670916bb4062a7f",
        "after_sha256": "491f4460f878d88fcc0c40c7a6b3c8358f5b88aa61fc9fc432bb8988f577fa1f",
    },
}
COMPRESSED_ORIGINALS = {
    BROADCOM: (
        b'eNrVG2tz4sjx8/IrJs7WxdRikNATVzl1GLBNFgMH+FxblSpqJI1sxSARSSzmKpXfnp4ZSUhCArz2XZIPtydmevrdPd0z4/HX23l3'
        b'0v+1N5miL1fo75VPhiwhwzeXwRKb7MOOP9ahs6hUxrCiMxre9GFhb9wbduOF0eC43fnavu3Nr2UJAK4fbkvmxv1R2czdt/ntgbnh'
        b'gbnB+MDk3axk8vph2pvOrzv37Xl72J1Pp9dHAQ8ClCCYdO51oSmKXC+Vium5tvN08fncxIsF4r/mK2y+4CdSAztUqWYB6w7wJN7j'
        b'ZQVTJ2IqwHDCyn3SxygySydr2K+j8MMM/PAo/GCcWTAYH11xN8usuJsdXtEf7cD7o4OwzO4J9EleEMUdXwQO9DDrD44vocGbLJne'
        b'tzvHl9jpJTeZJZEk8cR82o1lTo+Uwz/EjpEaKIced/q9LDgdKddrNqqSld3rtG6jRYNedzqfTfq3t5DwEkPQUfox6N22O9/Yz0rl'
        b'z9e+hy3TWyLb8Zcb7JOKY7vkn+h8xzKsvXmcq3NJqNaqFYRobuSDv8rzYfu+d3llRFguNos8AE26/dHw8kqtS0JdVKW6rOZhRtd/'
        b'63Vml1efz/dwVy9ygxG+an2zmONVEOK6l0c3HT1MOr03oguxXzd+axbjmj9MBpdXz2G4umw0NptNfbGxHfeJ+HUQugFJ7CJWXyOP'
        b'4K49vbu8woJmSoZqNDVNlyRTswyiihbGiijaLUE3LVU1FdLUVIkYGhZ0pYUNU1JNqyVJitm0KmQRlJpGmYvvM41SF4W6otabWl36'
        b'CNs0LN/5TvxGbCL6sfKJsXYW4ceYa750VgFZnGK1n0ewfz9OZsWGaapYNyVNsGXdNsVmyxI0STRtS1NEqn9MRFlsGYJh6iaWFE0X'
        b'xaaqyTJRBYKJILQOGkaei5r+LsvIdcBArSN/iF0Wjrt+bfzxkXPYBlLTVrHV0m1sGkZLkBVVVm3L1A1FNgxBEnTVagqyqEhNRbJb'
        b'pqpYQlOSsWK1BExg6GhwCHNR0t8dIZC9JP3/2gzvSGC2SDRB1TA2FUNtGqpm6IZKZFMRtVZLoGlNkCWphU1RFVSFGCIkOUm0Ibm1'
        b'MAFzchu9Jw4UgWWp3yM/QTZZev8r0YBbtkx3AixbuiVh0bQEu0kMXRN0cHe9ZWiaLWBNlAVbUC2ZtEhTlBTblGXbshRJqhDXcuyC'
        b'f4sChHJy05/cP7YnvXcGSLPMMt6KuPZmY5eprEztx9YxVT/9doLDuyTcEKMODl9fu44R1J2w8e8YfSOpfArN0bKIIElNQdDhHxFs'
        b'YDRJSzZ0qGQ0bAoaFpWWCRZTbUnWIUFIRMRNUSNqUzNMwTIj5VcqFoGII6jrbdwF6JMGHVC86Q/2PYyLQBXDpCicpQJSCM5lDoQO'
        b'VillYlc+n5PveIGimjgmzzqvasLVV+K7ZDHmlXLEWrQiOwX1M6tDG11i4/UipCzM+jMqRFJKytLrK9o4PlmQIEDBerXy/DAWhpok'
        b'oEkomq9vnBen/sKI1D3/qUHcxjogfhAFaRBx85V77SXtwhGKu867x/kEur7R/dUWRv+MugSsaiHPRVBOz6cP4/FoMkOhh5b4hQAr'
        b'PkEbgkzsIqgeiBmil6VnXRjmEiPP5z+CwABU2a7/5zS2LwwsVkT0c+EYF6bnW45J4T+fOzYqbI6gY2QtZO1LTKx6fAHrVqMVlNdq'
        b'5DjTxPAP/UF33u1PqonWwOcTHTfiCKa6pP/VX2iyaz/MRoNRu0uxMFO316E39j2D9+UAcd8bPlxeiZEnlTpLg3cgcSeCCgSufIoU'
        b'Hs8luv4U+g7k4JBUPlnMegE1359m7cltbzYHcWUN3Omnn9JDKngYBWcumEVJT3ZAl4cPD966li4pE46dGxRKR031Q+Ipf7B4TAQw'
        b'd2oyXlCpfDKfPccE9j+tfG+5CtEZxRMnTUSdzfHcM5iPieYrL5h6JosV/A9yxbMDCliFsASBy3mbAG29NY3QSIPhc4ITeTb7maZX'
        b'pwxxQ+yKbEUA3IbnLdDZTcyXDMVCE4oRZAPXiEcF2pUR6NxbWAgMYyxI9SzN4SgZ3wlpQ3IAJbHEZpHvoI6AMgLQfRutXZpXajsB'
        b'nKCQS00v4JJV93Keyajmz/MFkz/IEkFnXKazA5qkBttnUREoM3qWx13H+F/gMXaqHKOqCvzsccmqdnReZOkZkDTXvk/ccLFFsfee'
        b'wD1z4gRuh+KJhAFaekEYe25IghCqDoRhT4IlLiEWsRjiwFsSNLwY3307STNhmuK+VujhzL5CNF3OKSR1BoPOyeuK+M4SWMeLrGKG'
        b'ZAPA6fm3a8XhmgCtrF2qBmK9y/TpQjWRdAT5FFFxH2POHp0bB9Fyz/NfgqxrAmzgrX3zpLDuemjueuE8HdQ14JtVNDRhvbjeBm2e'
        b'cch+UWSWR+vLxLGK6FEX8EIoQ5wovwB9sjSIRb0iYqCGtiTkaPohICXxGlZFoV+8aQ3oOuYzxWZg7k1tE1YGY+AgDMrXPmPf4h7r'
        b'b1eQcTGsWhAf02ScQopR8Ax5OfRWYH+GrIhPKPDCZwQJHHXGD8gnXNYfiG/YEqMdJu/V018eoI5NrD0hS+87AbwuodJif5uypAOW'
        b'4XvQbo8t8Js4yLcle1KQ25T8fZqZ3Y/R5TqiYUaFhBIJ4sX3vNAOkLOEEqnOKdCq0yfW2iQMLoIInN9gh9syHOsVpQm9xkuBGvEW'
        b'fauX6GjeGU16k96vU1gVQMEBKees4wF/PhgrYHIBYsc1F2uL5NSUV3asojOlpta0ml5r1UShJoo1UaqJyhktErLFy3xBnrC5TS8V'
        b'1VpTrzVbNUkoWkAP7zT55SixWhrPnsWYq0JRC7V7QFYY/Bi8c+Hw7GumpUfuGrzXj52z94qXKwi/8xdCVtyEzMUBXAGNLLbVSwaH'
        b'kHLCAprb4UMUd6tAgDJDQcKffRv30oaie0C4XZEfsdFtbVgbjE8zyrB2NzvRGhwthX+b1hNRYlW0Ebr6K2rTfS4euaUj3TXECBtG'
        b't6nJWwaeHhmM6chgnBoaMqBhauRuxobuZumFHQ4H/8+OykI8Lgtpvjqc1Q4bO2h2xl/WUW5PWUE9hTGzW1YbFhXYU56wQbEGtMJB'
        b'urY+VvjnrBVlM6DgBdTZGD5IP7Bv0TwGiX5Ny11OL5VdjpIp72Uiz8u1NGlPK+h2MkMULMn67Bqaag7onh1j8M2MUVK8oVT0kglV'
        b'z/JC7X6QkaMKKldDQonerceECjbIvevWZGHPZZWFRYz1E/LW4WodMu2xAZt7I1g+7VJu2mui9diyHLofQpTuofKhoIOyEHYk1wm3'
        b'4FvEfEkQMyQUijBEAdvqYuJQnhDfxiYp3t6GJQ5IL5xz8sUlDaVK31iEPnYDG4pWaFvJMeHSi9csLCgKx4UiFeopSGPd+3YdPeyK'
        b'vWcMNUCXuRfakYJoBWxLDmJ57l9CVuAnDeAbBGRvAg6IyPJHJg+4JyXy7RHpGd6oPIl2niADwAoajyYRqqao9OPZa9zpX/LqWVBr'
        b'/AP27ehDZyBTr8NAFElp9viUJjaPljZ7jyEOqWa4p5pjQg8/ROhmLGuzmXzsvuTkS8loAuRXY0Vo8YfONdJJ+kga+UgUn1Cwog5F'
        b'8/h37CyoJPU3a28wPqQ+vrP+Dq7FEb9bzeAuOU+S36yBu9khDfCq4agG9uqpYwrgeN+tAEn8fb2jczC6ouop31pdT0Zfe8OyNLtj'
        b'1fC9F+KWJ0OEkguqg+fLoDnTd1iHVuGzNNGvoxb68MUDOk+O6qH9NF+qkKU3hynGzwDfcQfS7/V6AFQXRZdVy6C06AwGauYweMdt'
        b'CDDHqO8uKb5cpe8n/vWvh+l1/OPHLwpiMok2ko/jlwfxc65TbxBiCmkz87iJrAzOG2LYoPmxWaRPpsj4TM3Y7tzgMfaASMTdS09a'
        b'mMTPwOqn8RRdbRQcjiePRfdiK/cEMikfYwY3WQZ5ffQESSDTbk1p6NYoXVpgbLAb0gaRl2OFEuXx7gcYc4HosRxtKPfvd/MQBS8g'
        b'8iC5G/gc+uSmfB9pwUOIPGTuCv4NuJOL+GKUb3kQkcfwQS8i9m+EI6Pmr4X3mM/fDBdKt3c5nJPg2P1w/MCyeiBCIm4/JEtCCiOw'
        b'z9sh8IgeB+1h5MUfnSpLusL8rW4O7HJ3Ubx34Zsa8E09+hmnB8CUaJ5eF4L2byaj+/nj4DLW4EXqBcJHZGuKM/k4KVszQ78hWzMK'
        b'mWx9YFfeM3KSn03sW8FpxA6mYeaGuwO3YnUnafghSB3Jk1fo50x61MIOcGON0uZu5TskpCe+XPelLUZ/1zjybpLWdZ5tO6YDcZVk'
        b'6oQk3r21pcvjy05+fZXjh6JKs5IoNYoNigC2SfB7q56cz0VbImwWTyRMTkKRqDE4qEURc2pR5f2sh+htSXnpmNtDyg1lf2A2gBoG'
        b'3awXi983GaCfU7VSFLim/RSlgJ/534zMRZE+/o6A2OuTfIhnnojzVLFcmijJNevlgr7y+JJ+G87B1gFLIwRl52J1JqmBAu7SA38y'
        b'8o4UYccpwuYpgiOEsCXYfGZHuDXDxMjcbtDGNGt0+gMIfj6nmKvJwEU0AAxUjycp9nb/aLawfzQ1UY97Y2ayj2Ymey8z7f6SINd2'
        b'0TF6Prs7JYs7mEzmybamTY0dGhbNOsvXuUlPkV+xVgICNZdvgw1Lpn3PfDGfnVXZ6rX76pRiXkrNkrlXXX3DAR2zBMIhtG7PPKlh'
        b'N9EVv+uc7u5o46clrEeOKmeac9nLrzC6ruVp0/AAM3rG9D5jvzKncgNVbEZUeapk5+brzPOO9F975CxKPeqAQZNuOt2vlewxuxsB'
        b'ihRou4RtEpTNgITRqQE/cpKU+PBJUpMvHZ3TiHLc3aWYxK8wditFWYrh5fgoS1HV5KtVIDb7q5Wc3HTsJMFTXetxwVnpcFByRU5Y'
        b'TT60+EsToi9VaJ66p8lSg54Kg+Iqn/wluvDpGz2Rti1GY9ceOPaRZ7VUxxBp6PU3G519Pu8OePosfvR5hi46FCqba8/4+2mO5h/v'
        b'QcPEhlzeH05n7QHH8cNSfT6/b3/tVQtp5RnjbWK1cXYCddp/0fe5jQxse9amwKeRWZueRZS6vTmEPgH6cTqG8CQYUPY5IXRRwTGC'
        b'+9Dvo/wWuhmq3J1Yn7sx1yHEKboownAqNwfemCcX1/SBeUQy+OcaB8/11Zb6TRFsclEOnlwGEj964CAFsp9VTjhejDuMJNKPeycs'
        b'2YuP4qYjFfyFUbvf2pcFbs5WSd/zRrPtndtUMzr6D8kfaCY='
    ),
    'toolchain/fortify-headers/Makefile': (
        b'eNp1UsGumkAUXT++YqIuMKniwKhgwsKHVMlDMIBtdwaYi0yLjIHBl/f3HbFtbJMms5icc+49Z+7coTJEDr9+NOxcCqQ6Y6TP8ByF'
        b'V6i/NmLKm7MylJKkZC2Sp2gAUMsL8Z428AlVLIe6BYq6mkKDRAloGxzRFmpo0godukwqkP9QoZs+la1i2UHzPccNYhcVvEEX3gBi'
        b'tbxeUsF4LUUKq/Oqo4BGahIeNl401pqugnZ6+fFEeYHjHzfuqedF2pxB3AXK4W17CtZ7d2XLnoIVH5MSUpmv7ZkvbhR7YbCy8RT3'
        b'QOT67jp2beNRGYfHyHFPhyhMwpV9ZuIZPUb+yi6FuLYrTZNc2WXTnF+07zfOWlZrI/W3+Xj6T+lmnchEcrrWZEYmmDxzfzKBUQAs'
        b'yIIY+tLKMSFQUIMuzPkCKAETm/mMzvNU74v3XhSF0Wm3jnfyqXoO2MxmBk4hzwpiUGxiolsEQw7L3JotLJyaGQFrUWQZpvO0sEih'
        b'E5jPlzpNqfLfwXJe5WXK6knWsYr2E6ZQsBrQjrdCc/jlyipQXkTTgQJyEYq/BV7dirSqlJeRul+/uWM0caTHLoyT0+vR8ze9DTpE'
        b'7mfvmz0YoI0bJxKyB/fPD31nt/aCXjOQW/Jo9ctlpMJNrtlIzSXYm73eI47Hyk9+mdxX'
    ),
    'package/network/services/dnsmasq/files/dnsmasq.init': (
        b'eNrVPWt32zayn61fgdJK/aieTuputUfZem2nzbmJnRs7be9Nsjq0SNncSKRKUra8rv77nQeeJEUr2W3Pud09jgAMBgNgMBgMBsPt'
        b'r7pXUdzNbkQ3zMfddNwZJ7NZEje2xXEyv0+j65tc7B7viYNe77v2Qa9/IM7nYfxLmneS9LrRuLg8ens57H/faLy7OB29eXt+fDLs'
        b'N+DfH4fdRZZ2M8QexNnMz35rNI5OTkavzo+PXo1Ozl8fvTwDUJP10/nF5dnR61OZ+cvR2ejFf5+cDXsWDGV4XqPx96OL0+Pzsxcv'
        b'f3zx8tXp0Ove+in1QLYF3YgnXuP018u3RwjHUOEyT30sia4lAOLBhiWWfDbv3iRZnnWDm/Hca1y+fQc9PDv+6fzthQShXt34aaia'
        b'6ubpIsvbfjy+SdJM4r18+fr056NXL08s8rLcz3WtLBxz6yc/Hb+BNl6/sSDThR40r4EAfz//8d2FGqC1hCDNV8n1IsMuxP4slMS8'
        b'fXF8+N1hf229dDLGcglNBB2/ffnmUgJPoyuniXY2TqN53slubODRyemb07OTC6cFqLq4Spbdf2Y3cQeZDIuQJTBD0K/F1SIz+WF8'
        b'C7N7cnbx+ujiv0eIffTz6dvhs0ZDUjCKruMkDUfJPN/dEw+NrWky9qcCkkOv2Ye6W9FEvBftfwmvqapMQj9fpGHmiY9/FflNGDe2'
        b'toplUHtX5ol2+zZMsyiJxe/iOg3noj3ri53jZDaPpqHIo1mI7UF5NtgBkPEiF+1gINqTgz3hAe730PZDsYHtfYHdEStPDKtpE7//'
        b'LlT2jZ+NcKxhMdTjuz38TIyH9SjPLmBhfQ7KOANWrsV5+eLyc7qdT/L6bkfzLMw/AyHB12KMJ/nnoeQKiHMSAcuN/SyEisAUnoiI'
        b'u3CZBIso+P0DpFK/PfdTf7YHv7cKvKmnBVv5619V3X2qeJUkufo9X4bt/ToMBgFNCdeyZRNVLq8OM4v2+tjaCqGO8CTUQHyg/n3w'
        b'RBr+tgizPAxa4go4n6uKbDGfJ2kuokzESS78Wz+a+lfT0BPPvz5gfMsoFzgLOGbwNw1hdGPOIbpx4td3EUt1F2lK10FSoQblqVoH'
        b'y6UamFs3lIWZP26sGo2lP4ddL7Alzq0/XYQgNR762+32ynMF0QOVPnky3F9JkfSVKAswyTJ6zHnEm1QXxu251zRb3Ojy9RuP2A3I'
        b'uQmXozwZoZiPCkSlLAZlGgCRmoPt3hKYe1tkOUhuKbyg2OstPTFPw0m01IIzxjUC9brd97329357ctR+8bG7snljG2c5ioHOKMAm'
        b'xDTKw9SfNuyho4WxLWBPAWEKfBHniUCCRRTAuC6JWbCv6bC5i+ydAsREeE96y8ETJAu5t7m7u9tbNrGJ589F/3BPPBGH33779HBv'
        b'T5ULWS7/0+VQuodDLwnq4bDhKhnBsIztIYvmzojhVtCDenc3KOvleERz6n6QIKF+SjMczZ886eD0Yqdp+9htwg+xLw6+hfZL+d+I'
        b'JlblEhJEgAERiK+Gqgnx9ddMD5Rt73egDOQOZDS2giQOG4pBUCaZ/tyE409Ohya49TudAs1jRmhLCsfo+MWPqw60R5VWHVZ71Fjc'
        b'0lDAIGTQKiGRRMpRbe6O/VwX7dGEv5zgXIfpxB+HyCdBche3RPYJ+C7KOwhxeQMFMQgD1iPEXTSdiqtQQJPTMBD+tR/FIomhOvAb'
        b'8Fb8CfEs5lrO7gbhLSpTCySLKYeREv/MULObQtuiHYofOov5nhTHE3+ahXuK6j4udVrZja0FdniMs9z+DbtJSggIzVC0QViJdmS1'
        b'8PzrNvX9dtjHeZGjQ3PSTG/Fcz0QmusgG+dpmlyPsD88S/MoSCZKGojnXehMN17AEABOZGqAvsYu5BrGa/5A840C68aPg2mY2hMO'
        b'fQ6BkEmS0k/oMivzN7B5TBfXnYC0tu5+MRclajk3DkHn7+5Lboe5h0XZRLzu1PckTzbMkgcKWUyOYN+a2hTCBoESx+FJFkKQdeAV'
        b'RepTnROEE38xxfX2TOeN4B/Q0xtanDOMJE/X6EEFVvVH12FOJKmqOFFMkcciWP5SmBB1U8G2r3PRY9xyF9Ai2uoxLO3ZF/Q4u4vy'
        b'8c3mXTYd+py+0DBJ+NIsmk5JYjSk1b0sTG8V0+kK7TZnD7GPBjYNb9fBQ1F1HT8IQKhl9gjKrBHwPGXIcbOwSQhChTNWrFE5de02'
        b'Y4N9+0l3f9W1qYDRjWd++mkEgii5m0ZZXuqBAmlrkEJPtOzjqnGY3yWAEVkQFnqEMpHEiUDOIPFui2urJY1oqASQ1Qo2HMbOqNk9'
        b'pFJnfExV0M7+YzSGy3E4z9eQGmWzZAElQVFWlbanIEoxj0WYTKAUa9LxffT6/N3ZpZACSW4BCo8U8Fuo13NFmNJ92AysDE+QVmdU'
        b'gS2lcdImUCPHyF5AveA+6C7pkZFjYRPqlVg7JpMCoyhhFqVRxRptqlKYOjrbx8sgmcEOWZp1Km2r4kJVOD3QoozUpFsV8WQhy9Yx'
        b'8wgHslRRF7dpSpv9Fi5RU50341FaFgRc0k6LcmDsgzpTVYEKLHiJWu6QNoeNJ9fEXGKyiMckNMTMB7k24oKnUADDHmCS9JUF8FMY'
        b'5+m9uAPtFg4vwFGwjaP6wdlwPmgJYExQj0FnIVxh5ohijRDmEv6C+FUoPNscocHkgfK9m4daoKbUVreb2BOBmJX+T4pftrhCBYo4'
        b'rGoAGg6NcpFHgaJRZ9AOgVquzpH06fXiIJLNXoWpwWXnaXR2ZhmjNbdsU5K9GcJwDwwpLRdNo7yng8wYh4oQTiB+GiLeDnGA9MzY'
        b'vcThT8eh0aXTcJbk4Z8+pKpZhUelNRqV8fgwKsjSMGoUf/AQjqN0vIhyewxB4z8/OR+QuernQxDjIdsIbvxbUPoV/F9B/wfmFx63'
        b'eDjw/qTR1xQoRDpDI9I5j0+ABi3NgEHyB08BSLR0PPVRE/pT2Vi3qxDpDI1I5zw+kBq0NJAGyR88kLdAT1IcygI3M4zgfsMBjUws'
        b'YzyDggaOp1w0E0ve/huoP8vF/G9/0nxY5CtUVpZGZuU9PisWcGlebER/8MzwPvnnsveMxRMjoYRGQKnHB4/ASsPGlf/gAUN1cu14'
        b'KWMhwOT+tUBlji458ACRCTRjZ9DhcSagFH7h383J/TemAo/zn9PZMk1wRriaaqJkqt8g+xunSO/qFU/FLtl8FGKK6ZxiFUZzVRS5'
        b'53M2zqpCTjX0aVyb+2SazzJ2DteoI4y7CCqwagR/9rhz8JN61jdI40KzsdvsgzFAQ5+opPnA17SDbzpN/rVCszRAqCtTaZVeFVfK'
        b'2KyTsVOEzKTJXeDEW4XIfLIMfgJOmPER/GKm3SLGQysm/VjBnwEcOah5hQVPviPghtAvLFVEIyQ6x9QNBLqmbblWcfiHvd7goDcI'
        b'e4OnV4P+04E/afW/P+j0D//S6XX633/fmvpzqjPz43vx+uhY+Gko5kmWRchneSLwuvmT8AUA5slcnJ91z1+8AA1o/AmtkrBvzOic'
        b'C0Tg8VadJmmtAWnA2i0PC9D2S/Z0ortZvB4V7fA3cehMLI7t+n5FwQC61ntKf/uD/gH9oN89+P209X4wuArDyUfdQyBB7N5Gab7w'
        b'p3tI4E0EOTBpGRWdvHt5Iuaw6b19cfz0af9bvIVCsTH0oCk4icPvblfsd1ee3RHic+ysy/lUcz3xQFJhGhS1bK+0+dqWx8BA0NRQ'
        b'FuLNENkhXIpie+VpApz7FrOyJWAJAfCYXRvnOad5hgJ7nkmcAjjOM+4K7lwXF/pVmvjB2M9yxdgmo+cso2noZyzAJaDOaLBw0BUd'
        b'4adzhzhsJsW0xWEYZG1TE1DJ/QJXpJbGg28I2spZrZoP2FFdQot3ZRHR2FI7DqGC3wBLswRVNe2YpxMr79HFoIefdjG+U0Ec0Ryw'
        b'8sxBElhHTuNHusopbtnEcU0SOMSpzMvYGWbTVVOOAlkfs6bqCeAKp1m4CUaFwKLPwmId+PObKKvcyGGsnY1cm+uMoXmWBK5lPU0W'
        b'oKRm+eJK/mSj2yTwsxve5Bhu6pOZUf17qH5kh2IBK9G5O4TFDM142u6qp8CgpXkg8rrdTrfN12eaFLwtE7Pg22wx42uJJIMTLc26'
        b'2CuC8u9288FkahmzZfpEOBfjiI0X91kezsQP/O/73kehXGVE0xoRujks96lv96lcfOAUl8ufuuVblUY2um9So9Vpmn6oLdgzN1KE'
        b'hmRFDbZHMUgE2+JoOhUv3yjDOxzSgygbJ7dhGgbi6l7fRqnruql/FeJ93S5bgcUk/EtvMCBT6+O02DSg4sFrhS4H8a4PW/fx2jKP'
        b'xnxrTDdbbJBDeZrE03sxjWYRGmM1xR3G8Q7YRVHLuiMbq+d+HJBd1cO9WWqD6FIG6EwrjEUzN/KPYh8p1MQP19Pkyp9myEAAOGJI'
        b'4lDHmh7N7bXDWusaoMxeWRLQ+GvgriKLPZeLSDKwyZcVZK80zqqiNdkGq+6nqxhqWgrN4dhrUYBbmiFaGui3tI1ewSkbPVnpdXtP'
        b'ngy6+yuPPS4+qyOHnqxCNvwtZcZHHLR7SgcT/GNLT//aPsSfnV+eDjSX4MEd+GMajaPcskBJ3wjiOOlslSVoIh4nU1A18Whfcfjk'
        b'PRF33oY+17BKsPZwWXOC2nqvDzj2bk05Q1fvVrwu1WtzdOKblYQmjHPkZBU3Jy5sPhD2wTdt+nc1JFUb/rSaiSfvS8xJfPynn8Pd'
        b'04WjyD96Ah8P3bP32NvsSK07jD5ZZWvQ38/PL9+9fUUOD9FkAjIzzkFI5ndhGDPrPBMgfSQXffFIudcO8g5Mc4xM6yExl2R19ny6'
        b'j7XxmJwKQClrXViZadjdydaS5Su70Dp61kwYjvbQ0S+JF80UgjKnugk/DWpUpUxKF0mSTKnMWP3RBphHbC/kApj68TXoKwNj+gaM'
        b'eGCVqZLhBcu1+UFttvZyqp35L1iROj3UW1Td7TFR4LaP0owu86hLjkhzMKFXIc6PML8kPmmrAL1/dHH6FjT+CyDGSommriJNE5ZX'
        b'ih4tcsJDNosT5rTyJbZqaVu8xvP9y4s3eHbTNxegpEwWU7IIZXqHEONFlicz0CPF7n2ySMUvR2d7HenV6Wrwqj/Gwchr2o7vXsO+'
        b'sl4VhjpbXMV8G8c8UBpqB3qeJnkCm5agH9Uzsy1OuHfKlTNO4rZUwfTgcE/j5A5nUhbixSXhLXMb6zao9DOhT9DnAjrG++ooSUeQ'
        b'CTvwJwOyvU0qPNJzDlOYRkFoOZRJcFBC8xtaNIIZGm9nYZphA0elrsjmVMUwOSYbNo9jhmTCKsoUBBJF7nY0CH4s/Gka+sG98Md5'
        b'BBxB9EhmhX04v7Eob4lFPEXBuUOCYQd3CjjLbq4EsEDRZyt0SNbuf7Yb3O/Es2Unsg/kJkH3zZrudBHHUXxNnNs2hJvh3pF4dzxZ'
        b'H0ZnkWEV4CKY/jRv0QX6jlQ9mMb+DhYncvbKfGxvKohDbyaU6PcK5gzU8rUpgxL9bze1eIj+wU2FjqT3L5msMKveQ7+jMU2pUqis'
        b'rH5tDdjsy3Ugs2kl6xEcViE4dBG4hlW3WUqVAQ4dgMPCNbSvL6D9QgGoebF/Hc7CODcwVmYRHFcR6kCGk51MlzDHgF0sGmVaZvPh'
        b'oFFr7PXcM6cn1h+y1eFzW7xZ5LRY+bTBJ0ECo0UMC5UkO62PwFocyv0qzPYanyHfzUsmbJ14nmwU2juZ/UhTqEp2CNcIrmzgn2UC'
        b'd43frFQUzHZFq11LyuCZ/ymEHSFlZ1waCFJTlKN/OJvn99r+w3zHLs1BlKEsdgypixjfWdCjMZ06PTvRv89OL18fXfwXefjLoeAt'
        b'pNssCWbPjBMcDVEuGKsN2ZGpGe1rQ1nQlpshG3RePqyRnVvegi0GKPrkgmrzWJDfGoqFxThSG5L0ygQRClOg5OeWVy1eW2LOVi4W'
        b'56Q5MB7Pso7QCNsCxVGfoG9Dj7dkOiCXXENIu2yS4ZFZgEeohaPSUiNhGVmbD+qV0zfq2JiRcU2erM2s2zLK0GTeWjnKbUvTKPvl'
        b'FoP477UGgwn8Jy3rm117eM3Up7al6mcTAMf9JA/NcX/sx8i7/wRdDS1Zvj7c8xa460+noA+2+3tUF89tU9yrEhQJgDJVFyC72R7U'
        b'geK3R2KewLzKnREd3ZWvYtMVh2QK2b+Jrm/Y8mF7x8pnQkoBbSFUq9f67qDX8/Qrmf1pcvd4VQAq19xj89gFVnp3dnH+6uXxy8vT'
        b'E6Tez5XjMbPnLXrgYr9Rr0H2PgCxuEiVhY0Pveptx2QaLunGi3mY9l1670ECFXBMZOYume1gZSRxkJFaXNuJYgekz74jbJjfLFlj'
        b'WaucLWroPZW860yNtbHR1PTUIL06Oj5mNfPk+Kc3NAbhMgdSYQ/QWsPaVcYLDJgduprl6WKcJ+lA9Qs6Sm9BUR/EBB0hTDcPJAkk'
        b'bNV522cuowGki0NDdxoGUcrS5lGKmmaxVZJmVr+h56kZkqNjpkA+/KLF5Oc5bgIZMj491lDvVFvK8PH66LhFHSAM/8aoYdsVA7bv'
        b'EIgNTfA9Bbb+bw9INvX9sW6zcnwctuTb19i5v6QXeXTTyAbUgAxxAfoFmctAhBHe+2bw0bn21cKfcbwfDD4qNt5yLRGyk8p4CfBS'
        b'pW/RgbhgzirSC3qWS3KQZVObZk00QDp0IyDiCFy6N6CQ9Dkg0k/HN0AkIipQyVg2Mbj0NgM70AYZh6jCU+Liyw3b7GHu1NgES5dq'
        b'jU0tqY7O5Zix5NONEn1/gsl6017aTxwtGr3GI0bqQumBLC3iGWk3Hnn1iJrsFNnROQ1yppld1FJWo1enZz9e/uQ59/AK1mbsurMD'
        b'P+CtYtlK055amoVD1sg1wzPWhvFNsEeOB4Ldbn7xUzyMD0jRVgdqrLwjsvs495dkXA5hfsc+vb6lgzd2hKH4pS2d/Q0bS/cDiY1W'
        b'sGle3dhU9tg8Jars+5b2VFAMa+5u6gyd0ZyPVmw2g74kaVB2t8psfyvB7Gi5dmS1dk3bJUsw4zruT25FsmepByeEXA4L04bHJP4F'
        b'65V/iJVyIZEvRyy3KYao9JLSfvvp7WY3JgCoLSPprbGtp7e13Ycj0bUxC3PKuofCZG19+TKXauNvXRcT9Z7UtqupdDK1iu9CiiYi'
        b'yznVMA/m+AEK9a8l6WxRm80HwoU2e/rRfOC6mMG/VquCCAYc0tFC4rVcR5eP2uKJkaGPU/+exGnB0sLFrlFCL25KPuLtj3i1qz8k'
        b'LD9/SNVPDpCjJwd/9ypGkIloMboWnZwL4zNbrhueMbL2YyNEQIq1XBawL5LGzm3U+NGrqC/iXPuRED9DeqB/Vy00kmCdlesGy0v0'
        b'sS6yFDK+EHLpw7loM2llzBBKYOktyBhDC35eVnNFAWbQaZgalCjT8ASnRZow1R6TbqCKQFUj3KzxxdFry4pK0hnxH2dpaqkr5MgB'
        b'SfiTXkV56qf3+LgeDpFwCpajmd/PgbbdZCJenrHA2BN30EpoQhQEfu6LmTyo34TLdfOV8hUm/LOYXaERL1xi1cLSc+4509ThzzR9'
        b'lEE1doOB0jYOyvAsq4TOskz31eglzdpnWHdh2xy2xuhrk6E2B/v5r78O4P+dTktkc7Qn/for/h/TCdmP8uh6kSwyyPz1106HQjUA'
        b'a8wyLJ5FS4pugiyUhsmkGP8Bm7ZjQHwYfBCbx4EoBw+RKD94WGnmT5GQkKr5QTiOIEfsZiEaAHKaaD57Uz9V9+jmKUdbhT+d7nVU'
        b'aJFCzAlbE4czEL4ZfOC5RZGgpmOlO4nbiPy5sp+Cgex8TEjQX3q8LE1H/Ntcxbqqq4FW1xQ6R3OQydrg1t5BZmUV7uEfR2dMkuXb'
        b'ZCN6dKbNBOUXaDBwQ6sfLYcKrTXX3RtbDWmSP7uplnFyk1qqCsCC8WEe11MzdG7m+DCZ3OYzaY6nQmmQZ0D2L8VfIEj5BwjSvrqA'
        b'hjqMSVbiNl6+uBi2pIaehewi3FdKuTx9+TNADX+j6b0nY9iQa4c/kxOKEM1dqYJSLJvfAVkAYGkojc472fY/Ovvv/wFr+ePu+2eH'
        b'H/eav2NGeyST+KuzD5kySZCQsf2h/+Hgw9Pt+c5eZduMnimA/qHJnM4jGe3iOZrkRpJ2lfYUlQfPv+5Xk/oh/5DjziA6+x+uovkt'
        b'E0Vz+uGKqSKKakiqiKFxzDbfKJ5AgbKqMXFikiYzuu4Ol/R0Psd5R2rpjlbsIMU77I8nGYJuT/gnnuP5Fzmj+DPIgL/bK2cAtjm1'
        b'TZ3XxyfFHPaTbhCr09AP0JS806V7Yjjmh2M48lE14kOt5GVdzWSOImW9euHEzuTu2U4ZSFLnwKq8nQjW6I628rvTCed4Pk0ZN3cq'
        b'GXrPaI2vr3RYWeuw8jztUscpV22qPMjLqz+1UjcF5mmsh1YKvpk15zUDL333jklyh5spp69GibMf2lMEMzPlshUHRoYkM0CqWVv0'
        b'0X3Z7l5j/dlHGtLp7SaFFZNBemBFgUCOYIe/t0IlJdNbcszln0GU8pYGlYf9qrdKCrs6PKm0erWkzfhW6A7HRQUakkYgAVoj+zNf'
        b'tDBsndz/2FJO8RgExVcA/ZJs9ziJShio5/kg1Rw3IhgGGZgSf1pBHShtx5vkUEomB2MoQZdWDhie+xHUAWsCiIk4yXhU2sJi2w4Q'
        b'zAKxMYxOXr6l0IWRUm1ViYfuyJXxnioDQZmmcZivQuR7OKPjVRkFZlIRVBpbC/KmWQzTu2XrepguWwn8aWzNPuH0t+eiGMGya5U5'
        b'lJphIVotILt3XhE1hqOcRRm+K7tJ7mI1qQM1ucX2tYFmW/iLPGlfh3GISmagbmqJg2kLoDcHnMsBQCmoUykI27+HzrUK6YXHxCI0'
        b'Ihh6TjRTnhsZoJPFzVeinZpgdqpeRYhLjbIUH1UHaQOEMNUBaPHk7gAHsbxFk58spoF25Knub0PFiHootLeyHha6EXQmbaKnogbv'
        b'ZE2MH1sRhTPJfjsV3j8qA3F2VDjMXfF7c4989zh9fPTm6O+w1Chml5vV03fL7aUw4WoTnKtAu8MveR7xLXcnMIV6mKW5lfJHUTYi'
        b'65BJ8jODwN3XKqEF/iY3AnysVtGoREW28yJ+7l85m/qotvBSsUd36D1zWnUGiEvdVy/yWvJndmf+mR4ByIt5LC5Fbj2kK6xS+7yJ'
        b'lh4KodMfVj3hyHGoA0V02qvE3XNejvxPsmDHTIkB7yjRRC6r6RuRn59VInum7qw0tY+NRf1QVI2EJLaqbbkSjzCsFOHtytubPCHL'
        b'B4V9o3c4Ly+OCeCkindL3KlBLHYqAW2VSy1eqxx3emKxFrnllVGsXTXrFfXr2n9m+6BUOPeCnLpJ0gjdTG5DfVp0cr3KinES+OGM'
        b'nwuhXzAlqkFZzcJXkSEfSPkykzOqq3DMorsoPvhkYiBRch019FhJEsMPl9YAxuE1OVVLWJWsBucIFUkaoCGr3eZkm9LVFUD3+20R'
        b'plGYcfy067ZMDimM1TqiWCmUJHFiHX6QoFEWjpxWOE81VV0T3VhDNGBlHF7OD9qcNBur0vVG/BhQ76j0PkcJRh2A6eT0xdG7V5cj'
        b'0Cox7vepvZ9WY2LzQlnVvVpk5tAACU+68VJBdWQ65vk2QgwXnzDAegea/hROp+F91mk67VdEN1zYTS6oSQp10Fw82iRCDIsNVI64'
        b'9YrOPKrTzGkfLyf5fJQmibbnezrHXMiZLKbM0gGtIiioooRIp7jAVk8oTHAl5YQwTuAwGk2xAoUbBs7E9Np1dRdNg7GfcoA12J3b'
        b'0teNhrZqjf8WxFriYKIa8zxNlvcycjJGYMNkWwZhXr9E5GWNXh5tfXuzZtWy9zIvWRnZtQLwt0UU5gqUEjXAGUZ/jvPIn46iuYne'
        b'pXPhrFpdETZxdULDGHfTqfROWSvT5rj7s/DAn2sEgD+PAvxkATpBaP8eyGtz5ppO0JnWT6kDnGhDis8++ood7c0YNgs94Dhe3a+4'
        b'xU/8W7xRnwgdxO5vNeJ+5MN/Vsi7I/jPq4W3gb1aY4SOryeKAfdqq6kge6IQdM8seIxmarGROvgrVlJpr2DetgDlkrfyvErs1HYW'
        b'/Ss0Qf4wVQ0MCwS6cgfLceYvlX1f5rQhq7oW32fDIsPr60qIEPDM/fEnEKQSMea0OWs9YmQ2cgdT1CDzUcb6Oh5uZ/d8k06rDVI1'
        b'lHmzKNbA8LsW1F8aUH9ZB6qMWFpvWQMn32gpeVPPjR6HHR3pV39VsUrrMSjXXSfqbH0VE21WVzNZjXXBZKtuXU3cWCWxivm9elKK'
        b'HTdPJYuYjHZSDjkrj2burfo6KL2M1gJIy9paAMfUhkf1Kj6oqV0ZE1duxt4j/lZltHrsykVsGpB6Az63lfbUh0case6Sim9BHqlp'
        b'R8rVle1M+9mF1sJkeH/SiEaozTgvDq38ntY+i0U6clPVJZsdHVbb+vS8FSLRWgDlcCRVmKTFrR6bBLLU3nXrIZbhFoqxcOsrOnFu'
        b'PVEV/XaNvELhy2YwRx7LLPq8D+Z2KNc6JEhVhCKpl69ZKb8gpCjPK1y0Zlac9ILZSwJIy5eLo3q0XZhV9e5sKdVap5UqdqXgVy/Y'
        b'PeeFdZ34H+W5tQW0MbV2/9GwuP/UQEaxVDo0PGxtvPvX4y/UglYeq4WBj0G9ns25yxjrWCZrxnMRR7AzF4aVM9Xo1vGvFWxZc6+V'
        b'53AY3zese+KmpUrxy1nWHsVbiryMqnqYWP7EVrm2DoPj1Bfue7VyNT7ueKU66g2zXePOjxm+59yYFZ7EuQY27FKO3VJvktGIB+r5'
        b'bYRuLe+OXwJU8etgzXJ/vbKrVfF+C+kUJk0UWt9bkDd3KoapVbPOF4Ihhk3zlaxCjCn77FEiUYsuJs4kKwSZdh8x4s4EXQgrCvJk'
        b'QRxr8suMY97pO+o651Td7xmbT8EGZPY6lcVvBPsVrtnsI6mvFrWlR+dQ7zlN1xidwEnhLYXxtjb1iiNSKlFDYhW4s8UFUoS7UO8L'
        b'CLFzG9ApW9aXpj3+agzfpbr3ehb2vTU2J4XGMRpwWv0suBjTZmwPMzKVziSuCmWgO3tvq4pplvGwGNCGuSdGy0mZXM43E4wpilQg'
        b'X06y8UpCFbRU9UkV+Swd738ZEI0GFg70QaTH+S31gp3CV2FkK7TqLOboD+rPMG5h//v+X5DN5kkMS+qr4krNkzn7k1EznnG0l4RT'
        b'AnvvcLLdUwNS6LPJ7xErNUv5hd6b7nt0YYCd7h981+nh/7pWL4oPQRlxWyNuJ2h7JuViS5+eqG3HI6WqvdKI8StY3oXIo6CqZWkm'
        b'Tz7xVzu45Zq91KFGVJFYdH7RUVHJtqYNB5gysVHpY2eFQa2+oyx+AbIYJFDZ7LZKFyHZfRbn6h7xQUbdqgJQVx3ykwC7brC6DsB0'
        b'JMieielqxeSS96/OJyfl4ahEKVrT8N6U3hl7OlbWqoJpuQIBLuIMziiW30ZFkfq+XkWZc8tYJolg2wp4GCdlhybQH6ywTzIlp5NT'
        b'LHJ7lvJtl1mRcDlrWDoKYWyo5gOXDr4Z6rp8Kb3uHmVOZPElCoWXqlYr0Q9aRmrhxji1/n5mbsAZtaqw/plb7Rs4fPlWEV1JB/nE'
        b'Z5flEJ9oDj2G9ZjjG2l1cxLgJ1qE9qlRlwbFwA3qYt86Ausk6y8MQ64NGGGYPBzw6mxbnMYUcaCABWU5yIAr2AfxWfHcz28azicd'
        b'JeCgN+jTpxzRfW7t8sYNtulW9FynCd6CC8ifPGnxR99IjwhcDww6uxcvMsptWKSgMjk0N0l20XWaLOZ2GbmdPK/ySCFd2fnWrSC7'
        b'SSbi8E57PdHj6hBjXCr/HhAh9xSzOKZL0em9vmeOZOQL+k4b6wL2/OoP6ebwy1wNWZlGA3Oy7RdvpFoUSp+XB6zrNZ2uedUS37kO'
        b'Kt8Q9eyg3/JjkoUNoO7ySmdUn9abVrlFnNrM3K/VcIARJyy7bKZRO8clAV383K+txLkFMuR5qaBuE+SoWGSa4sfPJCSkBQFw6DOj'
        b'3P1S6TJR+lZxWWm09tfqGpuMIhouhBOST49ifUUU2Xbswg2rYRAVO5LkhtXsrzBUfVViQzTm4xrlb3xsiMJ86KT8pZYNUegv1ZQ+'
        b'l7MhAvWZH1H6hNHGk4dfYXA/ArFhValElgKNblTZvBwTFS/JNqUA30gJ97mUrlo2bT82F/iO0H2sInTc0fWC5LEZSm+NfJJvVTed'
        b'm6Wpyc8sv0iukXSZp5E2I5gMKcd0Rp384u+hEZQRUNan0GvFkg3Hwkg5hVW6Mz1zzVanfPfy9kjIb0iTuoTfF+vyV8QifMElg02E'
        b'QUuHmYEaFBduSv7+FFHfPM2Z4+Dsvj3iuBr0xusqyW/2uDq6u8UJB+oH+b6YBnvizo9zxGkixaMp7T6D45zZnzdmOHIRUMEs9cxu'
        b'lb1JyCXIzmenAs7e3AHh0HO88R73I/vPdIgjxHzx+uEXsO5b2o2WwRe3yN9DL71u2qjR2S0fHgslrne2AXN8l537JV6Y2sxUXJdw'
        b'FAIERYsYWztKtm3laWnCUavA5eYszT7YHDtE6HLoZUUbq9pwocpw0pdiIhTdeZqM8XjehSNXN8KweR+lI+IaHIMB1SYXU51N77ls'
        b'KPW0i2knnYoDTllQ6/pg3gvVWEvwfo0/Kln6zGQDg24m4wAOh2E80p845K8KcgnyDZ0RBPrOoDiSjtjHwuIG0f5Elo6il786Hnry'
        b'HUFnjnFki5jZnG2wOV8Gc63qHI3TrR7Gt+IdDNTIWNSH5brlZtFI5d/FZafAaDK2PARBCoW3hYeRFuDaSLs2VFUwW/m80W2nVO/r'
        b'r40MK8CuGQ6JqAit5xqvXf6J7m5ai0RPQJL+LsCIucae5mrNXFh3Gfbv0cnpm9Ozk4t1iJ3DkrW5ipKBbR2GwlsBUTgmiqZ5g1Rk'
        b'iDUoyRY3Bx36LuDfdOLmn5f/q76LjY6O9JMdS6txjdK78ooQ5nJFf7rcdohC+bDfpeBV5prGLncvahxXqrVUFAE5Nv4aO371SBv7'
        b'v+rseJpkoRYa7oOyZF73nkzfAFn3N7VPxOqukGoviDz7QoZ3I3PXNLTfOPxn7mm+6PJl/SY5jUU7m2xITGl/aMgNtuZhV2e/Q1Fj'
        b'8WO7gR0QNU8jfCxrz6LROeWTbDYDrH8z3nekYrVLjATj373GZzwA5zrDXsMSuOYlOk+rdKKxLc2Gu0udtdyCOvuei9B5jGDOWqBB'
        b'49jJO3yFKONhM00xpGmH3315bMu3TjsIJZw4wGovryb4M0A5pgzQinYRpg9VYlhuWyrc8g/0KpRS7meh3e3RfRGvNhmKIY1LQH3S'
        b'OwVNxFTBTnYEPdPDDxfT86yunOxOdmOGYHzlvIbHJ9+yQSsGi4xFph8hAxBHfJR2UTtmnQlgob+/bFa9yRqaD4TZn+txu9fXdyOW'
        b'r0Ld64Ctwgtayqp5AMsU2C9gzTeDrHewzM72Z4O2xQsccX1tpALNqu/ywIbGNzImoKdU9ugjQArJuxiTunomZHihcRhQoFJ89Sdc'
        b'EFkXiAyXc23VH4gd+FcGCvm439wRz7uwnrsxxmCEsf7eY+oFRh4N6VNM9BnUkUQrsW4VB1d9qU0YWt3QurKiPCHyJ7YdXnSnB6fT'
        b'5dSm+YqSnGr5j/5+DOrbZbq8qlW8GZdUdLJIMwarFYvKHsOBPuOvjXdKH52r6rTN98zXFVFozKXHSIkH6/Pl7pt8JXjcCuqhrYyz'
        b'IUWgI1fS8YhkpHBkDksira2jyy+wrnkNa0mqZP7lgur/m8RRnFdisv/8fCfzz5tugHdn+/8A6S1O+Q=='
    ),
}

# Complete original net/smartdns/Makefile from the clean fixed packages commit.
COMPRESSED_FEED_RECIPE = (
    b'eNqdWHmT2kYW/9v6FL32pILKCA2IY2CXTTRCZogZoASkkqqtolpSCzojJLklmZ2Uaz/7vtYBEgiTia+h+71+9/HDH9ByMfpNmlKL'
    b'eCGRJjbxIupQwgZovJhKSuNe8pnk4ogw4YPwAWl+8MrodhehmiWi1n3zQWrdtxQ0o9YLWhBvi2rB6z7exz9v95i6Dcvfi4JAPcuN'
    b'bYLuaqv5YjQxRJnFLgkb+xdBWHweb2bqsz4YhnvMItsLk6tfdWM5mc8Gw3av0UxuDH2qq0vg66SPlvO1ocHxrpaLEKX0c/ZWbESY'
    b'NbZ/Frg3a2M6GO6iKAgHsmz5NnF9bDe2NNrFJjdWTq2Xc1vkVIRsEJfgkJTl/5RIflKXT4PhPW62FUIempZl9rDSNHvw+95q9e0u'
    b'7hLSbuJOW1GaNu512r1er9nvtzqdfgs7zVabWP1eIupxPZmONhAg7tXxIMpFFystSSPyrE5mK/irw/tTQv51npB/J8zTiabPeDgv'
    b'8lygbj5NpvpyMMyOqRptPvs0GW9G+kKfjYCYnReq9lkd65s8dFJMi07l3BVsAw8SIe/8MEJVVBaHkWRSz94SL+EqiF2ohjqd6pDU'
    b'piAY6+Vqw2mfdHW1NrjhZkxdW2JpzE4M07n2WR9B1oq1OZlp0/VIT0MeYOsFbwkv0Zyj0ZDhj4u9rcxNSv6RCnzCs/pZB4tWUA4h'
    b's9Ljr6qx/DhEkKjhecps4lCPoEUq4VRyI+Lg2I0EhJa6tkqawCP8qKkrfTw3fofskujgsxfOsn581mfrwXCyQKptMxKGJETYs9EM'
    b'70kIHKvJalrsLoRKTXA4HL5X/wLxwM6rxoK0u5qFXfeqG2JuAkQhJOwrFBhCx2r4SJWH7sClJo78PbXQR/joBzCLQveGZtkmocVo'
    b'EFHfE5b8cjRbIgq+I9cHixA/pgrRYUetHcKWRYIoTAhfYsJeESPwM4Qrh/n77JmXhhZZLoVZGNaFLTl7E4JX2ZM9fKSBS1AchBEj'
    b'eF/QGiLL96yYMRDjvtaTnDASxcwLUbQjyMFhBMoRJC7yc3UNYe259IUg8HCPwy8/gj+uK2US6yj3/oqkVAvxLPYaREejKVTEAVKM'
    b'Rv4K+Qx+PDVuRJc375tSa+NwZ/qY2aXsHs29qyW9pxraUz4KRPTzP2or1Rjrq81/H7qbLYEp8O1b4cYlW2y9irdNLdWCerIFxRQ5'
    b'4PDRjDSOt5yHxeA5DoUNJcgkspIj3Z5qPrk8MuO06xqc64xkuiDZpTAmaFBFt2CC+Psqiu3DtPYkE2rypcElVNPBuQP4Sb1tylT2'
    b'a+QfPL7fTqE6EDNJ7MKYr+aDIfT9+Ti4PgrSx430TbZORzCRBkNAAB2peS+1OifKcX/jbk/pKS3H7rSbpmkrClG6vR7pKs2O5Tzg'
    b'vkUU02m1H+Dp88Qw5ka2UFu2df9AOm1H6Zq432717G7rod/rt/tts912rG6/q+BO0zIdxTG7LbPZ7zndjgXiFdy973fS2Zjs0rIH'
    b'0h38qoWxCR0j1Rv15FjwRxT/l1wlpc+7Dopqg02Tka8l3nyQ8y7gaxJ2NtASlSny+PMiIY98G8kLRgLMiPAu01G6PfWWQB2PfEG1'
    b'u9r1BSvWRS6GfIXBlUnLk14vey0WGa8UBufZv9iUISlA6bYqgJCzInoH7tkWjri4aQ5TeBxE9A2B+0jSbsngeFA1NvMFX3IwDyQJ'
    b'higNJCi+wPf4OIStDhGkTmUcNWCDJj2LY3b7N+JYQ/8R3r0L4nBnX1iO/lkgnnmRkrxgj6gXRtyS0w2LPZRgkFyAH9glWYEbb6lX'
    b'HGYZGcyFSTjfFBAXxxJiQuTQ4tNUHS+H71NLf5k/LsX3CS0boNqRDpMMYJ3kx1Dv8x/qd7UShyhmw1nLL1Ixj5PZaKzPNvpvK0Pd'
    b'aFN1NobxzSVCml5D5vvRkOP5+VR7Asy5MebzVRKq9LmF2dbPXJe+QmoD5vORiop+wRhKKyZ1mDpATUog3xdFMCeKdUlyCIa9B/vs'
    b'/Xc535dEpgEAG/7wzXQD8CgcwybW69IfTfEi6txbsSJvx49iZXFebJOsKnidTmbLFeDVtKTuak1RjkMmhwBu09Np25zO1KNRw65+'
    b'XdwJlzf5lghJVEHkehq2fFuwDC1ZLcLO5khRBtSNWNH47NzQ3PHTWr0pJMPaMgeIBxbJyYouxKgiFGeEog7eVH9BSXG9V4SgtP3f'
    b'Lv0CIVSouEQRb9dTQBpVpVDAIW+XfYFVrldiAc/8bT1nmOe6snNw9HaNpwI7g4Dn3XoqsNtY9eY4gK9A35kVOw4SivWsLao8uVgr'
    b'/H8y4KuMnA/7bAlwRM439+VQ5nbk7zcA/EK/ZKJcpl21pLwsZb6FrjjDv4rytZLHsIxrku2exfOIbQCx/AUuKYE2/wfyhAAc'
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_script(name):
    path = PROJECT / "scripts" / name
    module = types.ModuleType(name.replace("-", "_"))
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


class OpenWrtSourcePatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixes = load_script("download-fixes.py")
        cls.vendor = load_script("vendor-sources.py")
        cls.originals = {name: zlib.decompress(base64.b64decode(data))
                         for name, data in COMPRESSED_ORIGINALS.items()}
        for name, data in cls.originals.items():
            if digest(data) != EXPECTED[name]["before_sha256"]:
                raise AssertionError("complete upstream fixture SHA256 mismatch: " + name)
        git = shutil.which("git")
        if git is None and os.name == "nt":
            candidate = Path(os.environ["LOCALAPPDATA"]) / "Temp/opencode/r3g-tools/git/cmd/git.exe"
            if candidate.is_file():
                git = str(candidate)
        if git is None:
            raise RuntimeError("real Git is required; these tests do not mock patch application")
        cls.enterClassContext(mock.patch.dict(os.environ, {"PATH": str(Path(git).parent) + os.pathsep + os.environ.get("PATH", "")}))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="r3g-openwrt-source-", dir=os.environ.get("R3G_SOURCE_PATCH_TEST_TMP"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.build = self.root / "build"
        self.project = self.root / "project"
        self.build.mkdir()
        self.project.mkdir()
        for name, data in self.originals.items():
            self.put(self.build / name, data)
        self.put(self.project / PATCH, (PROJECT / PATCH).read_bytes())
        self.put(self.project / SELECTED_PATCH, (PROJECT / SELECTED_PATCH).read_bytes())

    @staticmethod
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    @staticmethod
    def snapshot(root):
        return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}

    def patched(self):
        return self.fixes.apply(self.build, self.project, "base")

    def vendor_fixture(self):
        self.patched()
        source = (PROJECT / "vendor/sources" / ARCHIVE).read_bytes()
        self.assertEqual(digest(source), SOURCE_SHA)
        self.put(self.project / "vendor/sources" / ARCHIVE, source)
        return source

    def test_fixed_commits_scopes_hashes_and_mixed_baseline(self):
        self.assertEqual(self.fixes.BASE_COMMIT, BASE_COMMIT)
        self.assertEqual(self.fixes.PACKAGES_COMMIT, PACKAGES_COMMIT)
        self.assertEqual(set(self.fixes.PATCHES), {"base", "packages"})
        self.assertEqual(self.fixes.BASE_FILES, EXPECTED)
        self.assertEqual(self.fixes.PATCHES["base"], PATCH)
        self.assertEqual(self.fixes.PATCH_SHA256["base"], "29b5648ec17783c5c0e01d1ca3cd91a0be180d22ddf8ebb0927376933a911e47")
        self.assertIn("mixed custom firmware", self.fixes.__doc__)
        self.assertIn("not an official OpenWrt image", self.fixes.__doc__)

    def test_complete_official_fixtures_and_real_precheck_apply_postcheck(self):
        self.assertEqual({name: len(data) for name, data in self.originals.items()}, {FORTIFY: 727, DNSMASQ: 37441, BROADCOM: 15658})
        original = self.fixes.provenance(self.build, self.project, "base", installed=False)
        self.assertFalse(original["installed"])
        record = self.patched()
        self.assertTrue(record["installed"])
        self.assertEqual(record["revision"], BASE_COMMIT)
        self.assertEqual(record, self.fixes.provenance(self.build, self.project, "base"))
        for name, hashes in EXPECTED.items():
            self.assertEqual(digest((self.build / name).read_bytes()), hashes["after_sha256"])
        self.assertEqual(set(self.snapshot(self.build)), set(EXPECTED))

    def test_real_git_dryrun_and_provenance_do_not_write(self):
        before = self.snapshot(self.build)
        self.fixes.provenance(self.build, self.project, "base", installed=False)
        self.fixes.git_apply(self.build, (self.project / PATCH).read_bytes(), check=True)
        self.assertEqual(self.snapshot(self.build), before)

    def test_repeated_apply_rejected_without_overwrite(self):
        self.patched()
        before = self.snapshot(self.build)
        stamps = {name: (self.build / name).stat().st_mtime_ns for name in EXPECTED}
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.patched()
        self.assertEqual(self.snapshot(self.build), before)
        self.assertEqual({name: (self.build / name).stat().st_mtime_ns for name in EXPECTED}, stamps)

    def test_each_original_recipe_tamper_rejected_before_writes(self):
        for name in EXPECTED:
            with self.subTest(name=name):
                self.put(self.build / name, self.originals[name] + b"# changed by user\n")
                before = self.snapshot(self.build)
                with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
                    self.patched()
                self.assertEqual(self.snapshot(self.build), before)
                self.put(self.build / name, self.originals[name])

    def test_partly_applied_state_is_rejected_not_repaired(self):
        self.patched()
        self.put(self.build / FORTIFY, self.originals[FORTIFY])
        before = self.snapshot(self.build)
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.patched()
        self.assertEqual(self.snapshot(self.build), before)

    def test_patch_tamper_rejected_without_recipe_writes(self):
        self.put(self.project / PATCH, (self.project / PATCH).read_bytes() + b"\n")
        before = self.snapshot(self.build)
        with self.assertRaisesRegex(ValueError, "patch SHA-256 mismatch"):
            self.patched()
        self.assertEqual(self.snapshot(self.build), before)

    def test_old_scope_and_nonboolean_installed_are_rejected(self):
        for scope in ("lede", "openwrt", "", "../base"):
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "unsupported"):
                self.fixes.provenance(self.build, self.project, scope)
        for installed in (0, 1, "true", None):
            with self.subTest(installed=installed), self.assertRaisesRegex(ValueError, "boolean"):
                self.fixes.provenance(self.build, self.project, "base", installed=installed)

    def test_wrong_pre_post_state_rejected(self):
        with self.assertRaisesRegex(ValueError, "after_sha256 mismatch"):
            self.fixes.provenance(self.build, self.project, "base")
        self.patched()
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.fixes.provenance(self.build, self.project, "base", installed=False)
        self.put(self.build / DNSMASQ, (self.build / DNSMASQ).read_bytes() + b"# tamper\n")
        with self.assertRaisesRegex(ValueError, "after_sha256 mismatch"):
            self.fixes.provenance(self.build, self.project, "base")

    def test_fortify_only_changes_explicit_zst_source_original_hash_retained(self):
        self.patched()
        original = self.originals[FORTIFY]
        expected = original.replace(b"PKG_VERSION:=1.1\n", b"PKG_VERSION:=1.1\nPKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.zst\n", 1)
        actual = (self.build / FORTIFY).read_bytes()
        self.assertEqual(actual, expected)
        self.assertEqual(digest(actual), EXPECTED[FORTIFY]["after_sha256"])
        self.assertIn(b"PKG_MIRROR_HASH:=" + SOURCE_SHA.encode() + b"\n", actual)

    def test_dnsmasq_exact_bounded_delta_preserves_other_resolver_logic(self):
        self.patched()
        actual = (self.build / DNSMASQ).read_bytes()
        expected = self.originals[DNSMASQ]
        expected = expected.replace(b"local resolvfile resolvdir localuse=1", b"local resolvfile resolvdir dnsport localuse=1", 1)
        expected = expected.replace(b"local noresolv resolvfile localuse=1", b"local noresolv resolvfile dnsport localuse=1", 1)
        anchor = b'\tconfig_get_bool localuse "$cfg" localuse "$localuse"\n'
        self.assertEqual(expected.count(anchor), 2)
        comments = (b'\t# DHCP-only instances must not own the local resolver, even with localuse=1.\n',
                    b"\t# Do not undo another resolver's nameservers when a DHCP-only instance stops.\n")
        guard = b'\tconfig_get dnsport "$cfg" port 53\n\t[ "$dnsport" = "0" ] && localuse=0\n'
        pieces = expected.split(anchor)
        expected = pieces[0] + anchor + comments[0] + guard + pieces[1] + anchor + comments[1] + guard + pieces[2]
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual) - len(self.originals[DNSMASQ]), 315)

    def test_port_zero_guard_static_start_stop_order_and_default53(self):
        self.patched()
        text = (self.build / DNSMASQ).read_text()
        start = text.split("\ndnsmasq_start()\n{\n", 1)[1].split("\ndnsmasq_stop()", 1)[0]
        stop = text.split("\ndnsmasq_stop()\n{\n", 1)[1].split("\nadd_interface_trigger()", 1)[0]
        guard = '[ "$dnsport" = "0" ] && localuse=0'
        for section in (start, stop):
            self.assertEqual(section.count(guard), 1)
            self.assertEqual(section.count('config_get dnsport "$cfg" port 53'), 1)
            self.assertLess(section.index('config_get_bool localuse "$cfg"'), section.index(guard))
            decision = section.index('[ "$localuse" -gt 0 ]')
            self.assertLess(section.index(guard), decision)
            self.assertNotIn("localuse=", section[section.index(guard) + len(guard):decision])
        self.assertLess(start.index(guard), start.index("rm -f /tmp/resolv.conf"))
        self.assertLess(stop.index(guard), stop.index('ln -sf "/tmp/resolv.conf.d/resolv.conf.auto"'))
        self.assertIn("dnsport localuse=1", start)
        self.assertIn("dnsport localuse=1", stop)

    def test_packages_scope_keeps_original_core_and_selected_webui_patch_and_pin(self):
        relative = "patches/packages/910-r3g-smartdns-download.patch"
        self.assertEqual(self.fixes.PATCHES["packages"], relative)
        self.assertEqual(digest((PROJECT / relative).read_bytes()), "1d43c5fa59364b56cb4b2255f65974ced3e3baea63096a6447f8f101f54f0994")
        self.assertEqual(self.fixes.PATCH_SHA256["packages"], "1d43c5fa59364b56cb4b2255f65974ced3e3baea63096a6447f8f101f54f0994")
        self.assertEqual(self.fixes.FEED_FILES, {"net/smartdns/Makefile": {
            "before_sha256": "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179",
            "after_sha256": "2992f642559498f4b939ecb7cbd58740275bb1cb22c5b21ec95094ce761bebda"}})
        root, project = self.fixes.roots(self.build, self.project, "packages")
        self.assertEqual(root, self.build / "feeds/packages")
        self.assertEqual(project, self.project)

    def test_packages_real_apply_precheck_postcheck_and_reapply_rejection(self):
        relative = "patches/packages/910-r3g-smartdns-download.patch"
        recipe = self.build / "feeds/packages/net/smartdns/Makefile"
        original = zlib.decompress(base64.b64decode(COMPRESSED_FEED_RECIPE))
        self.assertEqual(len(original), 4843)
        self.assertEqual(digest(original), "e1dc8aaefa5cae77d40e8a4d43602ac38651e70f372598c3cd5510e66e04c179")
        self.put(recipe, original)
        self.put(self.project / relative, (PROJECT / relative).read_bytes())
        before_base = {name: (self.build / name).read_bytes() for name in EXPECTED}
        record = self.fixes.provenance(self.build, self.project, "packages", installed=False)
        self.assertEqual(record["revision"], PACKAGES_COMMIT)
        applied = self.fixes.apply(self.build, self.project, "packages")
        self.assertEqual(applied, self.fixes.provenance(self.build, self.project, "packages"))
        self.assertEqual(digest(recipe.read_bytes()), "2992f642559498f4b939ecb7cbd58740275bb1cb22c5b21ec95094ce761bebda")
        for snippet in (b"SMARTDNS_BASE_VERSION:=47.1", b"PKG_HASH:=0a143ee81ccb7a31b7b7b0c29d6a6ee41a54331da75477719925592af124ec97",
                        b"WITH_UI=0 WITH_DHCP=0 WITH_ZLIB=0", b"piku-core.diff", b"r3g-core.patch", b"$(R3G_SMARTDNS_DIR)/smartdns.init"):
            self.assertIn(snippet, recipe.read_bytes())
        before = self.snapshot(self.build)
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.fixes.apply(self.build, self.project, "packages")
        self.assertEqual(self.snapshot(self.build), before)
        self.assertEqual({name: (self.build / name).read_bytes() for name in EXPECTED}, before_base)

    def test_packages_recipe_tamper_rejected_without_base_or_feed_writes(self):
        relative = "patches/packages/910-r3g-smartdns-download.patch"
        self.put(self.project / relative, (PROJECT / relative).read_bytes())
        self.put(self.build / "feeds/packages/net/smartdns/Makefile",
                 zlib.decompress(base64.b64decode(COMPRESSED_FEED_RECIPE)) + b"# user changes\n")
        before = self.snapshot(self.build)
        with self.assertRaisesRegex(ValueError, "before_sha256 mismatch"):
            self.fixes.apply(self.build, self.project, "packages")
        self.assertEqual(self.snapshot(self.build), before)

    def test_vendor_allowlist_is_only_original_fortify_source(self):
        self.assertEqual(self.vendor.SOURCES, {ARCHIVE: (FORTIFY, SOURCE_SHA, EXPECTED[FORTIFY]["after_sha256"])})
        self.assertIn("libbpf 1.6.2", self.vendor.__doc__)
        self.assertIn("not an official OpenWrt image", self.vendor.__doc__)

    def test_vendor_real_archive_seed_and_second_seed_no_overwrite(self):
        source = self.vendor_fixture()
        self.assertEqual(self.vendor.seed(self.build, self.project), (ARCHIVE,))
        destination = self.build / "dl" / ARCHIVE
        self.assertEqual(destination.read_bytes(), source)
        stamp = destination.stat()
        self.assertEqual(self.vendor.seed(self.build, self.project), ())
        self.assertEqual(destination.read_bytes(), source)
        after = destination.stat()
        self.assertEqual((stamp.st_ino, stamp.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual([p.name for p in destination.parent.iterdir()], [ARCHIVE])

    def test_vendor_recipe_tamper_rejected_before_dl_creation(self):
        self.vendor_fixture()
        self.put(self.build / FORTIFY, (self.build / FORTIFY).read_bytes() + b"# user recipe\n")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_unpatched_recipe_rejected_before_dl_creation(self):
        self.vendor_fixture()
        self.put(self.build / FORTIFY, self.originals[FORTIFY])
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_archive_tamper_rejected_before_dl_creation(self):
        source = self.vendor_fixture()
        self.put(self.project / "vendor/sources" / ARCHIVE, source + b"tampered")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_existing_bad_archive_rejected_without_overwrite(self):
        self.vendor_fixture()
        destination = self.build / "dl" / ARCHIVE
        self.put(destination, b"existing user file")
        stamp = destination.stat()
        before = self.snapshot(self.build / "dl")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            self.vendor.seed(self.build, self.project)
        self.assertEqual(self.snapshot(self.build / "dl"), before)
        self.assertEqual(destination.stat().st_ino, stamp.st_ino)
        self.assertEqual(destination.stat().st_mtime_ns, stamp.st_mtime_ns)

    def test_vendor_missing_source_does_not_create_dl(self):
        self.patched()
        (self.project / "vendor/sources").mkdir(parents=True)
        with self.assertRaises(FileNotFoundError):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_hardlinked_source_is_rejected(self):
        self.vendor_fixture()
        os.link(self.project / "vendor/sources" / ARCHIVE, self.root / "archive-link")
        with self.assertRaisesRegex(ValueError, "unlinked regular file"):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_hardlinked_recipe_is_rejected(self):
        self.vendor_fixture()
        os.link(self.build / FORTIFY, self.root / "recipe-link")
        with self.assertRaisesRegex(ValueError, "unlinked regular file"):
            self.vendor.seed(self.build, self.project)
        self.assertFalse((self.build / "dl").exists())

    def test_vendor_hardlinked_existing_destination_is_rejected(self):
        source = self.vendor_fixture()
        destination = self.build / "dl" / ARCHIVE
        self.put(destination, source)
        os.link(destination, self.root / "destination-link")
        before = self.snapshot(self.build / "dl")
        with self.assertRaisesRegex(ValueError, "unlinked regular file"):
            self.vendor.seed(self.build, self.project)
        self.assertEqual(self.snapshot(self.build / "dl"), before)

    def test_vendor_old_libbpf_material_neither_selected_nor_overwritten(self):
        self.vendor_fixture()
        legacy = "libbpf-1.7.0.tar.xz"
        self.put(self.project / "vendor/sources" / legacy, b"historical archive is deliberately not an input")
        self.put(self.build / "dl" / legacy, b"existing unrelated archive")
        self.assertEqual(self.vendor.seed(self.build, self.project), (ARCHIVE,))
        self.assertEqual((self.build / "dl" / legacy).read_bytes(), b"existing unrelated archive")
        self.assertNotIn(legacy, self.vendor.SOURCES)

    def test_vendor_cli_message_describes_single_verified_archive(self):
        self.vendor_fixture()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = self.vendor.main([str(self.build), str(self.project)])
        self.assertEqual(result, 0)
        self.assertIn("pinned fortify archive; published 1.", output.getvalue())
        self.assertNotIn("both", output.getvalue())


if __name__ == "__main__":
    unittest.main()
