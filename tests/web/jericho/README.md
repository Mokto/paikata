# Jericho differential corpus

`expected/` holds what Jericho 3.4, configured as ZAP 2.17 configures it, reports for each
file in `cases/`. The Rust port in `engine/src/web/jericho` must reproduce it exactly.

Regenerate after changing `cases.py` or `Dump.java` (needs Docker and the Jericho JAR from a
scanner image that still ships ZAP):

```sh
python3 tests/web/jericho/cases.py tests/web/jericho/cases
docker run --rm --network none -v "$PWD/tests/web/jericho:/w" -v "$JAR:/j.jar:ro" -w /tmp \
  --entrypoint sh "$JDK_IMAGE" -c 'javac -d /tmp -cp /j.jar /w/Dump.java &&
  java -Djava.util.logging.config.file=/dev/null -cp /j.jar:/tmp Dump /w/expected /w/cases/*.html'
```
