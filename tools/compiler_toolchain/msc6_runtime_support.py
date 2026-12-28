"""Provide linkable architectural state for MS C generated-code checks.

Layer: Tooling/gates.
Responsibility: emit the target runtime definitions required by generated C,
using Lowering's authoritative GP storage ABI. This is not an emulator or
semantic recovery pass. It must not replace generated function bodies.
"""

from __future__ import annotations

from inertia.lowering.gp_word_runtime import (
    DEFAULT_GP_RUNTIME_ABI_8616,
    GPRegisterRuntimeABI8616,
    coherent_gp_runtime_definitions_8616,
    coherent_gp_runtime_header_8616,
)
from tools.compiler_toolchain.msc6_data_group_image import (
    DATA_GROUP_IMAGE_MISPLACED_SYMBOL,
    DATA_GROUP_IMAGE_SYMBOL,
    DataGroupImage,
    data_group_image_support_source,
)


def msc6_runtime_state_declarations(
    gp_runtime_abi: GPRegisterRuntimeABI8616 = DEFAULT_GP_RUNTIME_ABI_8616,
) -> str:
    """Declare the known GP ABI before generic missing-global preparation."""
    from inertia.lowering.gp_register_state import runtime_gp_state_symbols_8616

    if gp_runtime_abi is GPRegisterRuntimeABI8616.COHERENT_WORD_VIEWS:
        declarations: str = coherent_gp_runtime_header_8616()
        return declarations
    return "".join(
        f"extern unsigned long {symbol};\n" for symbol in runtime_gp_state_symbols_8616()
    )


def msc6_runtime_support_source(
    gp_runtime_abi: GPRegisterRuntimeABI8616 = DEFAULT_GP_RUNTIME_ABI_8616,
    *,
    dos_segment_state: bool = False,
    data_group_image: DataGroupImage | None = None,
) -> str:
    """Emit GP support, optionally binding DOS segments to live CPU state.

    With ``data_group_image`` the original data-group bytes are defined ahead
    of every other data item, and ``inertia_init_segments`` records whether
    that copy sits at its original DS offsets.
    """
    from inertia.lowering.gp_register_state import runtime_gp_state_symbols_8616

    definitions: str
    if gp_runtime_abi is GPRegisterRuntimeABI8616.COHERENT_WORD_VIEWS:
        definitions = coherent_gp_runtime_header_8616() + coherent_gp_runtime_definitions_8616()
    else:
        definitions = "\n".join(
            f"unsigned long {symbol} = 0UL;" for symbol in runtime_gp_state_symbols_8616()
        )
    image_support = (
        data_group_image_support_source(data_group_image) if data_group_image is not None else ""
    )
    # A far pointer built from the near array supplies DS, so the guard holds on
    # every 16-bit Microsoft target; a flat target has no segment-relative
    # placement to verify. FP_SEG and FP_OFF read through a far pointer lvalue,
    # and C89 keeps declarations ahead of statements inside the block.
    placement_declaration = (
        "#if defined(_MSC_VER) || defined(_M_I86) || defined(M_I86) || defined(__MSDOS__)\n"
        "    void far *image_address;\n"
        "#endif\n"
        if data_group_image is not None
        else ""
    )
    placement_check = (
        "#if defined(_MSC_VER) || defined(_M_I86) || defined(M_I86) || defined(__MSDOS__)\n"
        f"    image_address = (void far *)({DATA_GROUP_IMAGE_SYMBOL});\n"
        f"    {DATA_GROUP_IMAGE_MISPLACED_SYMBOL} =\n"
        "        FP_SEG(image_address) != inertia_ds\n"
        f"        || FP_OFF(image_address) != {data_group_image.group_offset};\n"
        "#else\n"
        f"    {DATA_GROUP_IMAGE_MISPLACED_SYMBOL} = 0;\n"
        "#endif\n"
        if data_group_image is not None
        else ""
    )
    segment_support = (
        "#include <dos.h>\n"
        "unsigned short inertia_cs, inertia_ds, inertia_es, inertia_ss;\n"
        "void inertia_init_segments(void)\n"
        "{\n"
        "    struct SREGS state;\n"
        f"{placement_declaration}"
        "    segread(&state);\n"
        "    inertia_cs = state.cs; inertia_ds = state.ds;\n"
        "    inertia_es = state.es; inertia_ss = state.ss;\n"
        f"{placement_check}"
        "}\n"
    ) if dos_segment_state else ""
    return (
        "/* Generic runtime state for rebuilt decompiler output. */\n"
        + image_support + definitions + "\n" + segment_support
        + "\nvoid aNchkstk(void) {}\nvoid __aNchkstk(void) {}\n"
    )
