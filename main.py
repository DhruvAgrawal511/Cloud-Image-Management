from modules import db
from modules import detector


if __name__ == "__main__":
    print("Recognizing a sample image...")
    detector.validate_user(
    image_location="validation/sample.jpg",
    owner_id=1,
    input_name="Robert Downey Jr")

