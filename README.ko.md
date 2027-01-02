# rsign

[English](README.md)

리눅스와 macOS에서 Xcode 없이 iOS 앱에 서명해요. [zsign](https://github.com/zhlynn/zsign)의 서명 엔진을
Rust로 다시 쓴 것으로, 최대한 빠르고 앱에 무엇이 들어 있어도 버티게 만들었어요. Rust와 C에서 쓰는
라이브러리이기도 하고, iOS 안에서도 돌아가요.

```
rsign -k cert.p12 -p 비밀번호 -m app.mobileprovision -o signed.ipa app.ipa
```

다른 서명 도구처럼 Apple 서명 인증서와 프로비저닝 프로파일이 있어야 해요.

## zsign과 비교

**서명이 같아요.** 같은 초에 시작하면 rsign과 zsign 1.1.3이 만든 앱은 바이트까지 같아요.
[`tools/compare.sh`](tools/compare.sh)로 확인하고, 앱 160가지의 IPA 242개(최대 796MB)가 모두 같았어요.[^1]

**2배에서 9배 빨라요.** 단위는 초예요.

| | 폴더: zsign 1.1.3 | rsign | IPA에서 IPA로: zsign 1.1.3 | rsign |
|---|---:|---:|---:|---:|
| 파일 785개, 185MB, 대부분 코드 | 1.15 | **0.26** | 5.2 | **0.7** |
| 파일 2246개, 447MB | 4.17 | **0.81** | 14.5 | **1.6** |
| 파일 1558개, 438MB, 대부분 리소스 | 1.75 | **0.84** | 13.1 | **1.5** |

펜티엄 G5420에서 세 번 중 가장 빠른 값이에요. 코어 2개에 SHA 전용 명령이 없는 CPU예요. IPA는 압축했고
(`-z 1`) 크기는 서로 비슷해요. zsign은 전부 다시 압축하고, rsign은 바뀐 곳만 압축해요.

**특이한 앱도 문제없어요.** 문제가 있으면 무엇인지 알려줘요.

| 앱 안에 있는 것 | zsign 1.1.3 | rsign |
|---|---|---|
| 자바 `.class` 파일 | 죽어요 | 다른 파일처럼 봉인해요 |
| 오브젝트 파일 (`.o`) | 실패해요 | 다른 파일처럼 봉인해요 |
| 실행 파일이 없는 프레임워크 | 실패해요 | 나머지를 서명하고 이름을 알려줘요 |
| 망가진 실행 파일·라이브러리 | 죽거나, iOS가 못 여는 파일을 만들어요 | 나머지를 서명하고 이름을 알려줘요. 앱에 꼭 필요하면 거부해요 |
| App Store가 암호화한 실행 파일 | 아무 말 없이 서명해요 | 켜지지 않는다고 알려줘요 |
| 확장에 남은 이전 서명자의 프로파일 | 남겨 둬요 | 지워요. 다른 기기용이거나 기한이 지난 것이에요 |
| 권한 값의 `&` | `&amp;amp;`로 써서 프로파일과 달라져요 | 맞게 써요 |
| 권한 값의 정수 | 1이 아니면 틀려요 | 맞게 써요 |
| 서명 명령을 넣을 자리가 없음 | 코드의 첫 부분을 덮어써요 | 못 한다고 알려줘요 |
| 옛 서명 뒤에 남은 바이트 | 서명이 깨져요 | 맞게 서명해요 |
| 링크 | 복사본으로 봉인해요. 앱 밖을 가리키면 서명한 복사본으로 바꿔요 | 링크로 두고 링크로 봉인해요 |
| IPA에서 `Payload` 옆에 있는 것 (산 사람의 계정이 든 `iTunesMetadata.plist` 등) | 남겨요 | 앱만 새 IPA에 넣어요 |

인증서나 프로파일의 기한이 지났거나, 프로파일에 그 인증서가 없어서 iOS가 거부할 앱이면 그것도 알려줘요.

앱은 누가 만들었는지 알 수 없어요. 앱에 무엇이 들어 있어도 rsign은 그 폴더 밖에 쓰지 않아요. 디스크나
메모리를 채우려는 속임수(압축된 항목들의 합이 파일보다 큰 IPA, 끝없이 펼쳐지는 plist)는 거부해요.
파일을 읽는 부분은 [퍼징](#테스트)해요.

[^1]: [`tools/zsign.patch`](tools/zsign.patch)를 적용한 zsign과 비교해요. zsign의 두 가지 차이를 없애는
    패치예요. zsign은 여러 아키텍처가 든 파일에서 마지막 조각의 `__TEXT` 크기를 모든 조각에 쓰고, 번들의
    실행 파일을 두 번 서명해요. 확장에 남은 옛 프로파일은 비교 전에 지워요.

## 설치

Rust 1.88 이상과 헤더가 있는 OpenSSL 3이 필요해요 (`apt install libssl-dev pkg-config`,
`brew install openssl@3`).

```
cargo install --locked --git https://github.com/JBsitekr/rsign rsign
```

crates.io의 `rsign`과 `rsign2`는 다른 프로그램이에요. 앱이 아니라 아무 파일에나 서명하는 도구예요.

## 사용법

```
rsign -k 인증서.p12 -p 비밀번호 -m 프로파일.mobileprovision [-e 권한.plist] [-R] App.app
rsign -k ... -m ... -o 결과.ipa [-z 단계] 입력.ipa
```

앱 폴더나 Mach-O 파일 하나를 주면 그 자리에서 서명해요. 프로파일에 인증서가 들어 있으면 `-k`에 개인 키만
(PEM·DER) 줘도 돼요. `-e`는 프로파일의 권한 대신 쓸 권한, `-R`은 앱에 프로파일을 넣지 않기, `-z`는 압축
단계예요. 0은 압축 안 함, 9가 가장 세요. 기본값 1에서는 바뀌지 않은 것을 옛 IPA에서 압축된 채로 복사해요.
실행 파일의 코드도요.

- 다른 사람도 쓰는 컴퓨터라면 비밀번호를 `RSIGN_PASSWORD`로 주세요. 명령줄에 쓴 것은 남이 볼 수 있어요.
- IPA는 `$TMPDIR`이나 `/tmp`에 풀어요. 앱 전체가 들어갈 자리가 있어야 해요.
- 걸린 시간과 서명하지 않은 것을 출력해요.

### 서명하면서 앱 바꾸기

```
rsign -k ... -m ... -b com.example.second -n "두 번째" -l tweak.dylib -o 결과.ipa 입력.ipa
```

| | |
|---|---|
| `-b ID` | 번들 ID. 확장과 워치 앱의 ID도 따라 바뀌어요 |
| `-n 이름` | 아이콘 아래 이름. 모든 언어에서 바뀌어요 |
| `-r 버전` | 버전 |
| `-I PNG` | 아이콘 |
| `-l DYLIB` | 라이브러리를 앱에 넣고 불러와요. `-w`는 못 불러와도 앱이 켜지게, `-P`는 확장에서도 불러오게 해요 |
| `-D DYLIB` | 이 라이브러리를 더 불러오지 않아요 |
| `-M 버전` | 설치할 수 있는 가장 낮은 iOS |
| `-S` | 앱의 문서를 파일 앱에 보여요 |
| `-U` | 앱의 목록에 없는 기종에도 설치돼요 |
| `-E`, `-W` | 확장, 워치 앱을 빼요 |

`-l`과 `-D`는 여러 번 쓸 수 있어요. 옵션도 결과도 zsign과 같고, 다른 점은 이것뿐이에요.

- zsign은 이름을 Info.plist와 중국어에서만 바꿔서, 다른 언어에서는 옛 이름이 남아요.
- zsign은 옛 ID와 같은 글자를 어디서나 바꿔요. `com.app`이면 `com.apple`도 바뀌어요. rsign은 앱에 속한 ID만
  바꾸고, 앱 ID로 시작하지 않아서 iOS가 거부하는 확장은 바로잡아요.
- zsign은 Info.plist의 다른 글을 망가뜨려요. `&`가 `&amp;`로 바뀌고 줄바꿈이 사라져요.
- 앱 ID를 딴 백그라운드 작업이 계속 돌아가고, 앱과 버전이 같던 확장은 함께 새 버전이 돼요.
- iOS 26부터 앱이 직접 만들 수 있는 확장 종류의 이름도 앱 ID를 따라 바뀌어요.

### 다른 명령

```
rsign verify APP                 서명한 앱이나 IPA가 스스로 적은 내용을 모두 검사
rsign compare APP APP            서명한 두 앱이 서명 시각만 다른지
rsign extract IPA FOLDER         풀기
rsign ipa APP OUT.ipa LEVEL      묶기
rsign matches IPA APP            IPA에 이 앱이 그대로 들어 있는지
rsign entitlements EXE           서명된 권한 출력
rsign list EXE                   불러오는 라이브러리 출력
rsign inject EXE DYLIB [weak]    라이브러리 추가
rsign remove EXE DYLIB...        라이브러리 빼기 (이름은 `list`가 보여 주는 그대로)
rsign change EXE OLD NEW         다른 라이브러리로 바꾸기
rsign p12check P12 PASSWORD      비밀번호가 맞는지
rsign ocsp PROFILE P12 REQUEST.der [REPLY.der]
                                 Apple이 인증서를 취소했는지. 요청을 쓰고 응답을 읽어요.
                                 비밀번호는 RSIGN_PASSWORD로 줘요
```

`inject`·`remove`·`change`를 하면 서명이 깨지니, 그 뒤에 서명하세요.

## 라이브러리로 쓰기

`cargo add --git https://github.com/JBsitekr/rsign rsign`로 넣은 뒤에 이렇게 써요.

```rust
use rsign::{bundle, change::Changes, pack, sign::Asset, zip};
use std::{fs, path::Path};

fn main() -> Result<(), String> {
    let read = |p| fs::read(p).map_err(|e| e.to_string());
    let asset = Asset::load(&read("cert.p12")?, "PASSWORD", &read("app.mobileprovision")?, None)?;
    let (ipa, app) = (Path::new("app.ipa"), Path::new("work/Payload/My.app"));
    zip::extract(ipa, Path::new("work"), None)?; // a new folder: what is there already stays
    Changes { name: Some("Second one".into()), ..Changes::default() }.apply(app)?;
    bundle::sign_folder(app, &asset, false)?;
    pack::write(app, Path::new("signed.ipa"), 1, Some(ipa), None)
}
```

C에서는 [`include/rsign.h`](include/rsign.h)를 쓰세요. `cargo build --release`가 `librsign.so`나
`librsign.dylib`을 만들어요. 서버라면 서명한 앱의 IPA를 디스크에 쓰지 않고 바로 내보낼 수도 있어요:
`rsign_plan_ipa`·`rsign_read_ipa`, 또는 `pack::Stream`.

## 동작 방식

- 폴더를 한 번만 훑고, 모든 코어가 한 줄에서 큰 파일부터 가져가요. 리소스와 실행 파일의 코드를 해시해요.
  일의 거의 전부가 여기 있고, 서로 기다릴 것이 없어요.
- 그다음 안쪽 번들부터 서명해요. 0.0몇 초면 끝나요.
- 풀 때 구한 체크섬을 크기·시각과 함께 파일의 확장 속성에 적어 둬요. 바뀌지 않은 파일은 서명할 때도 묶을
  때도 다시 읽지 않아요. (같은 크기로 고친 뒤 시각까지 되돌려 놓은 파일만은 알아보지 못해요.)
- IPA에서 IPA로 갈 때 바뀌지 않은 것은 다시 압축하지 않아요. 실행 파일의 코드도요. 압축된 파일은 블록을 이어
  놓은 것인데, 서명은 실행 파일의 맨 앞과 코드 뒤만 바꿔요. 그래서 양쪽 끝의 블록만 새로 만들고, 그 사이가
  그대로인지는 체크섬으로 확인해요.
- Apple 기기에서는 CommonCrypto가 CPU의 전용 명령으로 해시하고, 다른 곳에서는 OpenSSL이 해시해요. CMS 서명은
  zsign처럼 OpenSSL이 해요. SHA 전용 명령이 없는 PC CPU(주로 2021년 전의 인텔)에서는 코드 조각 네 개나
  여덟 개를 한 번에 해시해요.
- 코드는 다시 쓰지 않아요. 서명은 코드 뒤에 붙이고 머리말을 마지막에 바꿔요. 도중에 끊겨도 다시 서명하면
  돼요.

서명은 zsign이 2026년부터 기본으로 만드는 것과 같고, Apple 도구가 만드는 형식이에요. SHA-256
CodeDirectory 하나이고, iOS 11 이상에서 써요.

## zsign에는 있고 rsign에는 없는 것

인증서 없는 서명(ad hoc), 확장마다 다른 프로파일, 따로 있는 인증서 파일(`-c`), 서명 결과를 다음 실행에
다시 쓰기(`.zsign_cache`), iOS 10 이하용 SHA-1, 윈도우, 기기에 설치하기.

## 테스트

`cargo test`는 인증서와 앱을 스스로 만들어 써요. [퍼징](fuzz/fuzz_targets)은 아무 바이트나 실행 파일, IPA,
plist, 인증서, 서명된 앱으로 읽혀 보고, 온갖 모양의 앱에 서명해 봐요.

```
cd fuzz && cargo run --release --bin seeds && cargo +nightly fuzz run macho
```

[`tools/compare.sh`](tools/compare.sh)는 가지고 있는 IPA를 zsign과 rsign으로 서명해 비교해요.

## 라이선스

MIT. 많은 부분이 온 zsign과 같아요. 만든 이 zhlynn에게 감사드려요.
