"""Выгрузка обезличенных данных о поездках в CSV для Yandex DataLens."""
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from app.extensions import db
from app.models import Tariff, Trip, Vehicle


def export_csv(out_path: str = "trips_datalens.csv"):
    app = create_app()
    with app.app_context():
        rows = db.session.execute(
            db.select(
                Trip.id,
                Trip.created_at,
                Trip.status,
                Trip.duration_minutes,
                Trip.distance_km,
                Trip.total_cost,
                Vehicle.code,
                Vehicle.vehicle_type,
                Vehicle.model,
                Vehicle.station_name,
                Tariff.name.label("tariff_name"),
                Tariff.price_per_minute,
            )
            .join(Vehicle, Trip.vehicle_id == Vehicle.id)
            .join(Tariff, Trip.tariff_id == Tariff.id)
            .order_by(Trip.created_at)
        ).all()

        with open(out_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f, delimiter=",")
            writer.writerow(
                [
                    "trip_id",
                    "created_at",
                    "trip_date",
                    "status",
                    "duration_minutes",
                    "distance_km",
                    "total_cost",
                    "vehicle_code",
                    "vehicle_type",
                    "vehicle_model",
                    "station_name",
                    "tariff_name",
                    "price_per_minute",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.id,
                        r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                        r.created_at.strftime("%Y-%m-%d"),
                        r.status,
                        r.duration_minutes,
                        f"{float(r.distance_km):.2f}",
                        f"{float(r.total_cost):.2f}",
                        r.code,
                        r.vehicle_type,
                        r.model,
                        r.station_name,
                        r.tariff_name,
                        f"{float(r.price_per_minute):.2f}",
                    ]
                )
        print(f"Exported {len(rows)} rows to {out_path}")


if __name__ == "__main__":
    export_csv()
