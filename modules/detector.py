from pathlib import Path
import face_recognition
from collections import Counter
from PIL import Image, ImageDraw
import pickle
from modules.indexing import indexing, generate_random_string

DEFAULT_ENCODINGS_PATH = Path("output/encodings.pkl")
BOUNDING_BOX_COLOR = "green"
TEXT_COLOR = "white"
TOLERANCE = 0.45  

Path("training").mkdir(exist_ok=True)
Path("output").mkdir(exist_ok=True)
Path("validation").mkdir(exist_ok=True)

def encode_known_faces(model: str = "hog", encodings_location: Path = DEFAULT_ENCODINGS_PATH) -> None:
    """Encode all faces in training folder and save to encodings file."""
    names, encodings = [], []
    image_extensions = {".jpg", ".jpeg", ".png"}
    total_files, processed_files = 0, 0
    print("🔍 Starting full face encoding...")
    for filepath in Path("training").glob("**/*"):
        if filepath.suffix.lower() not in image_extensions:
            continue

        total_files += 1
        if filepath.parent.name != "training":
            name = filepath.parent.name
        else:
            name = filepath.stem

        print(f" Processing {filepath} → label '{name}'")

        image = face_recognition.load_image_file(filepath)
        face_locations = face_recognition.face_locations(image, model=model)
        face_encodings = face_recognition.face_encodings(image, face_locations)

        if not face_encodings:
            print(f" No faces found in {filepath}")
        else:
            for encoding in face_encodings:
                names.append(name)
                encodings.append(encoding)
            processed_files += 1
            print(f" Found {len(face_encodings)} face(s)")

    print(f"\n Summary: {total_files} file(s) checked, {processed_files} file(s) produced encodings.")
    if names and encodings:
        with encodings_location.open(mode="wb") as f:
            pickle.dump({"names": names, "encodings": encodings}, f)
        print(f" Encodings saved to {encodings_location}")
    else:
        print(" No encodings created. Please check your training images.")


def add_new_face_to_encodings(image_path: str, name: str, model: str = "hog",
                              encodings_location: Path = DEFAULT_ENCODINGS_PATH) -> None:
    """Add a new face encoding to the existing encodings without re-encoding everything."""
    if encodings_location.exists():
        with encodings_location.open("rb") as f:
            data = pickle.load(f)
    else:
        data = {"names": [], "encodings": []}

    image = face_recognition.load_image_file(image_path)
    face_locations = face_recognition.face_locations(image, model=model)
    face_encodings = face_recognition.face_encodings(image, face_locations)
    if not face_encodings:
        print(f" No faces found in {image_path}")
        return
    for encoding in face_encodings:
        data["names"].append(name)
        data["encodings"].append(encoding)
    with encodings_location.open("wb") as f:
        pickle.dump(data, f)

    print(f" Added {name} to encodings.")

def _recognize_face(unknown_encoding, loaded_encodings, tolerance=TOLERANCE):
    matches = face_recognition.compare_faces(loaded_encodings["encodings"], unknown_encoding, tolerance=tolerance)
    votes = Counter(name for match, name in zip(matches, loaded_encodings["names"]) if match)
    return votes.most_common(1)[0][0] if votes else "Unknown"


def _display_face(draw, bounding_box, name):
    top, right, bottom, left = bounding_box
    draw.rectangle(((left, top), (right, bottom)), outline=BOUNDING_BOX_COLOR)
    text_left, text_top, text_right, text_bottom = draw.textbbox((left, bottom), name)
    draw.rectangle(((text_left, text_top), (text_right, text_bottom)), fill="blue", outline="green")
    draw.text((text_left, text_top), name, fill=TEXT_COLOR)

def validate_user(image_location: str, owner_id: int, input_name: str,
                  model: str = "hog", encodings_location: Path = DEFAULT_ENCODINGS_PATH) -> None:
    print(f"\nValidating user: {input_name} with image {image_location}")

    if not encodings_location.exists():
        print("Encodings not found, generating now...")
        encode_known_faces(model=model, encodings_location=encodings_location)

    with encodings_location.open(mode="rb") as f:
        loaded_encodings = pickle.load(f)

    input_image = face_recognition.load_image_file(image_location)
    input_face_locations = face_recognition.face_locations(input_image, model=model)
    input_face_encodings = face_recognition.face_encodings(input_image, input_face_locations)

    pillow_image = Image.fromarray(input_image)
    draw = ImageDraw.Draw(pillow_image)

    for bounding_box, unknown_encoding in zip(input_face_locations, input_face_encodings):
        recognized_name = _recognize_face(unknown_encoding, loaded_encodings, tolerance=TOLERANCE)
    _display_face(draw, bounding_box, input_name)

    pillow_image.show()

