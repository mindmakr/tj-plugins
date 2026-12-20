# `tj:geo`

Deterministic, zero-dependency geospatial math helpers for [tinyjump](https://github.com/mindmakr/tinyjump) apps. Runs inside `@server` methods and device code with zero network, plugin, PII, or device permissions.

## Install

```sh
tj add geo
```

## API

- `distanceMeters(lat1: number, lng1: number, lat2: number, lng2: number): number` — great-circle Haversine distance in meters (`R = 6371008.8 m`).
- `pointInPolygon(lat: number, lng: number, ring: number[][]): boolean` — ray-casting test with inclusive boundary check (open or closed `[lat, lng]` rings; accepts `[number, number][]` on tinyjump v0.2.3+).
- `LatLng` — coordinate pair alias (`number[]`, representing `[lat, lng]` in decimal degrees).

All coordinates are validated: finite latitude in `[-90, 90]` and finite longitude in `[-180, 180]`.

## Example (paired with `tj:device` `from: "location"`)

```ts
import { distanceMeters, pointInPolygon } from "tj:geo"

const DEPOT_ZONE: [number, number][] = [
  [51.500, -0.140],
  [51.500, -0.110],
  [51.520, -0.110],
  [51.520, -0.140],
]

@server @read("anyone") object Geofence {
  @allow("signedIn") verify(lat: number, lng: number): { inZone: boolean, distM: number } {
    const inZone = pointInPolygon(lat, lng, DEPOT_ZONE)
    const distM = distanceMeters(lat, lng, 51.5074, -0.1278)
    return { inZone, distM }
  }
}
```
