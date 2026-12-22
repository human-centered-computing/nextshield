# NextShield Java local preview

From the repository, run `./java-core/demo/start.sh` with JDK 17 or later.
Open the printed `http://nextlife.localhost:<port>/nextshield` URL in Chrome
on the same Mac. The port is allocated by the OS; this never replaces the
NextLife portal or its reverse proxy. Press Ctrl+C to stop.

The page renders real results from the repository's Java masking engine.
The fixed examples are synthetic, and the readable token labels are shortened.
It does not accept user text, send requests to NextAI, or expose the internal
mTLS endpoint. Do not enter or deploy real data through this demonstration.
